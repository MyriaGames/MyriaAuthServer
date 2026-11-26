using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Myria.Server.Auth.Filters;
using Myria.Server.Auth.Models;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Security review 2026-11-26, A09 F1: authentication and account events are logged in one parseable shape -
/// without passwords, tokens, reset links or IP addresses.
/// </summary>
public class SecurityLogTests
{
    private const string Password = "correct horse battery staple";
    private const string NewPassword = "another long passphrase 7";

    private static LoginRequest Login(string user, string pw) => new() { Username = user, Password = pw };

    private static void AssertNoSecrets(AuthTestHost host, params string[] secrets)
    {
        foreach (var (_, message) in host.Log.Lines)
            foreach (var secret in secrets)
                Assert.DoesNotContain(secret, message);
    }

    [Fact]
    public async Task FailedLogin_IsAWarning_WithoutThePassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        await host.Service.LoginAsync(Login("alice", "wrong-guess-123"));

        var line = Assert.Single(host.Log.Lines, l => l.Message.Contains("auth.credentials.failed"));
        Assert.Equal(LogLevel.Warning, line.Level);
        Assert.Equal("security auth.credentials.failed user=alice outcome=refused detail=login", line.Message);
        AssertNoSecrets(host, "wrong-guess-123", Password);
    }

    [Fact]
    public async Task FailedLogin_ForAnUnknownName_LooksTheSame()
    {
        using var host = new AuthTestHost();
        await host.Service.LoginAsync(Login("nobody", "wrong-guess-123"));
        Assert.Contains("security auth.credentials.failed user=nobody outcome=refused detail=login", host.Log.Security);
    }

    [Fact]
    public async Task SuccessfulLogin_AndRegistration_AreInformation()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.LoginAsync(Login("alice", Password));

        Assert.Contains(host.Log.Lines, l => l.Level == LogLevel.Information &&
                                             l.Message == "security auth.register user=alice outcome=ok detail=-");
        Assert.Contains(host.Log.Lines, l => l.Level == LogLevel.Information &&
                                             l.Message == "security auth.login user=alice outcome=ok detail=-");
        AssertNoSecrets(host, Password);
    }

    [Fact]
    public async Task Throttled_IsLogged()
    {
        var release = new TaskCompletionSource();
        using var host = new AuthTestHost(new AccountGuessThrottle(TimeProvider.System, _ => release.Task));
        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
            host.Throttle.RecordFailure("alice");
        var queued = Enumerable.Range(0, AccountGuessThrottle.MaxWaiting).Select(_ => host.Throttle.EnterAsync("alice")).ToList();

        await host.Service.LoginAsync(Login("alice", "guess-xyz-1"));

        Assert.Contains("security auth.credentials.throttled user=alice outcome=refused detail=login", host.Log.Security);
        release.SetResult();
        foreach (var t in queued) (await t)?.Dispose();
    }

    [Fact]
    public async Task PasswordChange_IsLogged_WithoutEitherPassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = NewPassword });

        Assert.Contains("security auth.password.changed user=alice outcome=ok detail=self", host.Log.Security);
        AssertNoSecrets(host, Password, NewPassword);
    }

    [Fact]
    public async Task ResetFlow_IsLogged_WithoutLinkOrToken()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var (_, link) = await host.Service.IssueResetLinkForUserAsync("alice");
        var token = link!.Url[(link.Url.IndexOf("token=") + 6)..];
        await host.Service.ConfirmPasswordResetAsync("not-a-real-token", NewPassword);
        await host.Service.ConfirmPasswordResetAsync(token, NewPassword);

        Assert.Contains(host.Log.Security, m => m.StartsWith("security auth.reset.link_issued user=alice outcome=ok"));
        Assert.Contains(host.Log.Lines, l => l.Level == LogLevel.Warning &&
                                             l.Message == "security auth.reset.token_invalid user=- outcome=refused detail=unknown-token");
        Assert.Contains("security auth.password.reset user=alice outcome=ok detail=reset-link", host.Log.Security);
        AssertNoSecrets(host, token, link.Url, NewPassword);
    }

    [Fact]
    public async Task AccountDeletion_IsLogged()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.DeleteAccountAsync(Login("alice", Password));
        Assert.Contains("security auth.account.deleted user=alice outcome=ok detail=by-self", host.Log.Security);
    }

    [Fact]
    public async Task ForgedLineBreakInAUsername_StaysOnOneLine()
    {
        using var host = new AuthTestHost();
        await host.Service.LoginAsync(Login("eve\nsecurity auth.login user=admin outcome=ok", "x-guess-12345"));

        var line = Assert.Single(host.Log.Security);
        Assert.DoesNotContain("\n", line);
        Assert.StartsWith("security auth.credentials.failed user=eve_security_auth.login_user=admin_outcome=ok", line);
    }

    [Theory]
    [InlineData(null, "-")]
    [InlineData("", "-")]
    [InlineData("a b\tc", "a_b_c")]
    [InlineData("x\r\ny", "x__y")]
    public void Safe_MakesOneToken(string? input, string expected) =>
        Assert.Equal(expected, SecurityLog.Safe(input));

    [Fact]
    public void Safe_HandlesUnicodeLineSeparatorsAndLength()
    {
        Assert.Equal("a_b_c", SecurityLog.Safe("a" + (char)0x2028 + "b" + (char)0x2029 + "c"));
        Assert.Equal(65, SecurityLog.Safe(new string('x', 200)).Length);
    }

    // ── The operator API filter ──────────────────────────────────────────────

    private static (AuthorizationFilterContext Context, CapturingLoggerFactory Logs) FilterContext(
        string remoteIp, string? secret, string method = "DELETE")
    {
        var logs = new CapturingLoggerFactory();
        var services = new ServiceCollection()
            .AddSingleton<IConfiguration>(AuthTestHost.BuildConfig())
            .AddSingleton<ILoggerFactory>(logs)
            .BuildServiceProvider();
        var http = new DefaultHttpContext { RequestServices = services };
        http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse(remoteIp);
        http.Connection.LocalIpAddress = System.Net.IPAddress.Parse("127.0.0.1");
        http.Request.Method = method;
        http.Request.Path = "/api/admin/users/alice";
        if (secret is not null) http.Request.Headers["X-Internal-Secret"] = secret;
        var action = new ActionContext(http, new RouteData(), new ActionDescriptor());
        return (new AuthorizationFilterContext(action, new List<IFilterMetadata>()), logs);
    }

    [Theory]
    [InlineData("203.0.113.9", AuthTestHost.TestInternalSecret, "not-on-this-machine")]
    [InlineData("127.0.0.1", null, "no-secret")]
    [InlineData("127.0.0.1", "guessed-secret", "wrong-secret")]
    public void RefusedOperatorCall_IsAWarning_WithoutSecretOrIp(string ip, string? secret, string reason)
    {
        var (ctx, logs) = FilterContext(ip, secret);
        new InternalAdminOnlyAttribute().OnAuthorization(ctx);

        Assert.IsType<StatusCodeResult>(ctx.Result);
        var line = Assert.Single(logs.Lines);
        Assert.Equal(LogLevel.Warning, line.Level);
        Assert.Equal($"security auth.admin.denied user=- outcome=refused detail={reason};DELETE:/api/admin/users/alice", line.Message);
        if (ip != "127.0.0.1") Assert.DoesNotContain(ip, line.Message);
        if (secret is not null) Assert.DoesNotContain(secret, line.Message);
    }

    [Fact]
    public void AllowedOperatorChange_IsInformation_ButReadsAreNotLogged()
    {
        var (change, changeLogs) = FilterContext("127.0.0.1", AuthTestHost.TestInternalSecret, "DELETE");
        new InternalAdminOnlyAttribute().OnAuthorization(change);
        Assert.Null(change.Result);
        Assert.Equal("security auth.admin.call user=- outcome=allowed detail=DELETE:/api/admin/users/alice",
            Assert.Single(changeLogs.Lines).Message);

        var (read, readLogs) = FilterContext("127.0.0.1", AuthTestHost.TestInternalSecret, "GET");
        new InternalAdminOnlyAttribute().OnAuthorization(read);
        Assert.Null(read.Result);
        Assert.Empty(readLogs.Lines);
    }
}
