using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Myria.Server.Auth.Models;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Security review 2026-11-25, A07 F1 + F4: a password change, reset or forced change ends the
/// account's existing sessions on every realm; the operator's emergency password is temporary.
/// </summary>
public class SessionRevocationTests
{
    private const string Password = "correct-horse-battery";
    private const string NewPassword = "another-long-password";
    private static readonly string[] TwoRealms = ["https://realm-a.test", "https://realm-b.test"];

    private static LoginRequest Login(string user, string pw) => new() { Username = user, Password = pw };
    private static string TokenOf(IssuedResetLink link) => link.Url[(link.Url.IndexOf("token=") + 6)..];

    private static List<FakeRealmHandler.RecordedRequest> Revokes(AuthTestHost host) =>
        host.Realms.Requests.Where(r => r.Uri.AbsolutePath.EndsWith("/revoke-sessions")).ToList();

    private static long ValidAfterOf(FakeRealmHandler.RecordedRequest r) =>
        JsonDocument.Parse(r.Body!).RootElement.GetProperty("tokensValidAfter").GetInt64();

    private static DateTime IssuedAtOf(string jwt) => new JwtSecurityTokenHandler().ReadJwtToken(jwt).IssuedAt;

    [Fact]
    public async Task Tokens_CarryAnIssuedAtTime()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var token = (await host.LoginAsync(Login("alice", Password)))!.Token;

        Assert.InRange(IssuedAtOf(token), DateTime.UtcNow.AddSeconds(-5), DateTime.UtcNow.AddSeconds(1));
    }

    [Fact]
    public async Task ChangePassword_RevokesSessionsOnEveryRealm_AndTheNewTokenIsNotCaught()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);

        var (result, response) = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = NewPassword });

        Assert.Equal(AccountUpdateResult.Success, result);
        var revokes = Revokes(host);
        Assert.Equal(["realm-a.test", "realm-b.test"], revokes.Select(r => r.Uri.Host));
        Assert.All(revokes, r =>
        {
            Assert.Equal(HttpMethod.Post, r.Method);
            Assert.Equal("/api/admin/accounts/alice/revoke-sessions", r.Uri.AbsolutePath);
            Assert.Equal(AuthTestHost.TestInternalSecret, r.InternalSecret);
            // The caller's fresh token must be issued at or after the cut-off, or the realm rejects it.
            Assert.True(new DateTimeOffset(IssuedAtOf(response!.Token)).ToUnixTimeSeconds() >= ValidAfterOf(r));
        });
    }

    [Fact]
    public async Task ChangePassword_StillSucceeds_WhenARealmIsUnreachable()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);
        host.Realms.ThrowOnSend = new HttpRequestMessageException();

        var (result, _) = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = NewPassword });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.NotNull(await host.LoginAsync(Login("alice", NewPassword)));
        Assert.Equal(2, Revokes(host).Count); // still tried every realm, didn't stop at the first failure
    }

    [Fact]
    public async Task ChangePassword_WithWrongOldPassword_RevokesNothing()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);

        await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = "wrong-password", NewPassword = NewPassword });

        Assert.Empty(Revokes(host));
    }

    [Fact]
    public async Task Revoke_GoesToTheRealmsInternalUrl()
    {
        using var host = new AuthTestHost(["https://public.test/luria"], ["http://127.0.0.1:5443"]);
        await host.SeedUserAsync("alice", Password);

        await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = NewPassword });

        Assert.Equal("http://127.0.0.1:5443/api/admin/accounts/alice/revoke-sessions", Revokes(host).Single().Uri.ToString());
    }

    [Fact]
    public async Task ConfirmPasswordReset_RevokesSessions()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);
        var (_, link) = await host.Service.IssueResetLinkForUserAsync("alice");

        Assert.Equal(AccountUpdateResult.Success, await host.Service.ConfirmPasswordResetAsync(TokenOf(link!), NewPassword));

        Assert.Equal(2, Revokes(host).Count);
    }

    [Fact]
    public async Task InvalidResetLink_RevokesNothing()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);

        await host.Service.ConfirmPasswordResetAsync("not-a-real-token", NewPassword);

        Assert.Empty(Revokes(host));
    }

    [Fact]
    public async Task ForcingAPasswordChange_RevokesSessions_LiftingItDoesNot()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);

        await host.Service.AdminSetMustChangePasswordAsync("alice", false);
        Assert.Empty(Revokes(host));

        await host.Service.AdminSetMustChangePasswordAsync("alice", true);
        Assert.Equal(2, Revokes(host).Count);
    }

    // ── F4: the operator's emergency password ─────────────────────────────

    [Fact]
    public async Task AdminResetPassword_ForcesAChangeOnNextLogin_AndRevokesSessions()
    {
        using var host = new AuthTestHost(TwoRealms);
        await host.SeedUserAsync("alice", Password);

        Assert.Equal(AccountUpdateResult.Success, await host.Service.AdminResetPasswordAsync("alice", "operator-issued-temp"));

        var (login, token) = await host.Service.LoginAsync(Login("alice", "operator-issued-temp"));
        Assert.Equal(AccountUpdateResult.PasswordChangeRequired, login);
        Assert.Null(token);
        Assert.Equal(2, Revokes(host).Count);

        // ...and the user can replace it with the temporary one as "old password".
        var (changed, _) = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = "operator-issued-temp", NewPassword = NewPassword });
        Assert.Equal(AccountUpdateResult.Success, changed);
        Assert.NotNull(await host.LoginAsync(Login("alice", NewPassword)));
    }

    [Fact]
    public async Task AdminResetPassword_SettlesOpenResetRequests()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.RequestPasswordResetAsync("alice", "alice@example.org");
        var (_, link) = await host.Service.IssueResetLinkForUserAsync("alice");

        await host.Service.AdminResetPasswordAsync("alice", "operator-issued-temp");

        Assert.Empty(await host.Service.AdminListResetRequestsAsync(openOnly: true));
        Assert.All(host.Db.PasswordResetRequests, r => Assert.Null(r.ContactEmail));
        Assert.Equal(AccountUpdateResult.InvalidToken, await host.Service.ConfirmPasswordResetAsync(TokenOf(link!), NewPassword));
    }
}
