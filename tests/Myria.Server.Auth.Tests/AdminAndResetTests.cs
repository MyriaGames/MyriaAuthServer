using Myria.Server.Auth.Models;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// The operator features: forced password change, the no-email password-reset flow (request ->
/// operator issues a one-time link -> user confirms) and admin-side account deletion.
/// </summary>
public class AdminAndResetTests
{
    private const string Password = "correct-horse-battery";
    private const string NewPassword = "another-long-password";

    private static LoginRequest Login(string user, string pw) => new() { Username = user, Password = pw };

    private static string TokenOf(IssuedResetLink link) => link.Url[(link.Url.IndexOf("token=") + 6)..];

    [Fact]
    public async Task ForcedChange_BlocksLoginWithCorrectPassword_ButNotWithWrongOne()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.AdminSetMustChangePasswordAsync("alice", true);

        var right = await host.Service.LoginAsync(Login("alice", Password));
        var wrong = await host.Service.LoginAsync(Login("alice", "wrong-password"));

        Assert.Equal(AccountUpdateResult.PasswordChangeRequired, right.Result);
        Assert.Null(right.Response); // no token: it is what grants realm access
        Assert.Equal(AccountUpdateResult.InvalidCredentials, wrong.Result); // flag must not leak
    }

    [Fact]
    public async Task ForcedChange_IsClearedByChangingPassword_AndRejectsReusingTheOldOne()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.AdminSetMustChangePasswordAsync("alice", true);

        var same = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = Password });
        Assert.Equal(AccountUpdateResult.Conflict, same.Result);

        var changed = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = NewPassword });
        Assert.Equal(AccountUpdateResult.Success, changed.Result);
        Assert.NotNull(await host.LoginAsync(Login("alice", NewPassword)));
    }

    [Fact]
    public async Task ResetRequest_IsQueuedOncePerAccount_AndSilentForUnknownAccounts()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        await host.Service.RequestPasswordResetAsync("alice");
        await host.Service.RequestPasswordResetAsync("alice");
        await host.Service.RequestPasswordResetAsync("ghost");

        var list = await host.Service.AdminListResetRequestsAsync(openOnly: true);
        var only = Assert.Single(list);
        Assert.Equal("alice", only.Username);
        Assert.Equal("Pending", only.Status);
    }

    [Fact]
    public async Task ResetRequest_KeepsContactEmailOnTheRequestOnly_AndFirstEmailWins()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        await host.Service.RequestPasswordResetAsync("alice", " alice@example.org ");
        await host.Service.RequestPasswordResetAsync("alice", "intruder@example.org");
        await host.Service.RequestPasswordResetAsync("ghost", "ghost@example.org");

        var only = Assert.Single(await host.Service.AdminListResetRequestsAsync(openOnly: true));
        Assert.Equal("alice@example.org", only.ContactEmail);
        Assert.Single(host.Db.PasswordResetRequests); // nothing stored for the unknown account
    }

    [Fact]
    public async Task ContactEmail_IsDeleted_WhenTheRequestIsDismissedOrUsed()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.SeedUserAsync("bob", Password);
        await host.Service.RequestPasswordResetAsync("alice", "alice@example.org");
        await host.Service.RequestPasswordResetAsync("bob", "bob@example.org");
        var open = await host.Service.AdminListResetRequestsAsync(true);

        await host.Service.DismissResetRequestAsync(open.Single(r => r.Username == "alice").Id);
        var (_, link) = await host.Service.IssueResetLinkAsync(open.Single(r => r.Username == "bob").Id);
        await host.Service.ConfirmPasswordResetAsync(TokenOf(link!), NewPassword);

        Assert.All(host.Db.PasswordResetRequests, r => Assert.Null(r.ContactEmail));
    }

    [Fact]
    public async Task StaleOpenRequests_AreDismissed_AndTheirEmailDeleted()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.SeedUserAsync("bob", Password);
        await host.Service.RequestPasswordResetAsync("alice", "alice@example.org");
        await host.Service.RequestPasswordResetAsync("bob", "bob@example.org");
        host.Db.PasswordResetRequests.Single(r => r.ContactEmail == "alice@example.org").RequestedAt =
            DateTime.UtcNow.AddDays(-AuthService.OpenResetRequestRetentionDays - 1);
        await host.Db.SaveChangesAsync();

        var open = await host.Service.AdminListResetRequestsAsync(openOnly: true);

        Assert.Equal("bob", Assert.Single(open).Username);
        var stale = host.Db.PasswordResetRequests.Single(r => r.User.Username == "alice");
        Assert.Equal(PasswordResetStatus.Dismissed, stale.Status);
        Assert.Null(stale.ContactEmail);
    }

    [Fact]
    public async Task ResetLink_WorksOnce_SetsPassword_AndClearsForcedChange()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.AdminSetMustChangePasswordAsync("alice", true);
        await host.Service.RequestPasswordResetAsync("alice");
        var id = (await host.Service.AdminListResetRequestsAsync(true)).Single().Id;

        var (_, link) = await host.Service.IssueResetLinkAsync(id);
        var token = TokenOf(link!);

        Assert.Equal(AccountUpdateResult.Success, await host.Service.ConfirmPasswordResetAsync(token, NewPassword));
        Assert.NotNull(await host.LoginAsync(Login("alice", NewPassword)));
        Assert.Equal(AccountUpdateResult.InvalidToken, await host.Service.ConfirmPasswordResetAsync(token, "yet-another-pass1"));
    }

    [Fact]
    public async Task ResetLink_IsStoredHashedOnly()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        var (_, link) = await host.Service.IssueResetLinkForUserAsync("alice");

        var stored = host.Db.PasswordResetRequests.Single().TokenHash;

        Assert.NotNull(stored);
        Assert.DoesNotContain(TokenOf(link!), stored);
    }

    [Fact]
    public async Task ReissuingSupersedesTheOlderLink()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        var (_, first) = await host.Service.IssueResetLinkForUserAsync("alice");
        var (_, second) = await host.Service.IssueResetLinkForUserAsync("alice");

        Assert.Equal(AccountUpdateResult.InvalidToken, await host.Service.ConfirmPasswordResetAsync(TokenOf(first!), NewPassword));
        Assert.Equal(AccountUpdateResult.Success, await host.Service.ConfirmPasswordResetAsync(TokenOf(second!), NewPassword));
    }

    [Fact]
    public async Task ExpiredLink_IsRejected()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        var (_, link) = await host.Service.IssueResetLinkForUserAsync("alice");
        host.Db.PasswordResetRequests.Single().ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
        await host.Db.SaveChangesAsync();

        Assert.Equal(AccountUpdateResult.InvalidToken, await host.Service.ConfirmPasswordResetAsync(TokenOf(link!), NewPassword));
        Assert.Equal("Expired", (await host.Service.AdminListResetRequestsAsync(false)).Single().Status);
    }

    [Fact]
    public async Task DismissedRequest_CannotBeIssued()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.Service.RequestPasswordResetAsync("alice");
        var id = (await host.Service.AdminListResetRequestsAsync(true)).Single().Id;

        await host.Service.DismissResetRequestAsync(id);

        Assert.Equal(AccountUpdateResult.NotFound, (await host.Service.IssueResetLinkAsync(id)).Result);
    }

    [Fact]
    public async Task AdminDelete_PurgesRealmsFirst_ThenRemovesAccountAndItsResetRequests()
    {
        using var host = new AuthTestHost("http://localhost:5001");
        await host.SeedUserAsync("alice", Password);
        await host.Service.RequestPasswordResetAsync("alice");

        Assert.Equal(AccountUpdateResult.Success, await host.Service.AdminDeleteAccountAsync("alice"));

        var call = Assert.Single(host.Realms.Requests);
        Assert.Equal(HttpMethod.Delete, call.Method);
        Assert.EndsWith("/api/admin/characters/alice", call.Uri.AbsolutePath);
        Assert.Empty(host.Db.Users);
        Assert.Empty(host.Db.PasswordResetRequests);
    }

    [Fact]
    public async Task AdminDelete_KeepsAccount_WhenARealmIsUnreachable()
    {
        using var host = new AuthTestHost("http://localhost:5001");
        await host.SeedUserAsync("alice", Password);
        host.Realms.ThrowOnSend = new HttpRequestException();

        Assert.Equal(AccountUpdateResult.RealmUnreachable, await host.Service.AdminDeleteAccountAsync("alice"));
        Assert.Single(host.Db.Users);
    }

    [Fact]
    public async Task AdminDelete_ReportsNotFoundForUnknownAccount() =>
        Assert.Equal(AccountUpdateResult.NotFound,
            await new AuthTestHost().Service.AdminDeleteAccountAsync("nobody"));
}
