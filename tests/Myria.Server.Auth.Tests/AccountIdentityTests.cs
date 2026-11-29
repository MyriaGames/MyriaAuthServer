using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Myria.Server.Auth.Controllers;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// One account = one identity everywhere. Realms identify players purely by the username in the
/// token and match it case-insensitively, so (security review 2026-11-25):
///  - A01 F3: usernames must be unique regardless of case ("bENN" could otherwise kick "Benn" offline);
///  - A01 F6: a username freed by rename/deletion stays reserved while an old token can still be valid;
///  - A01 F2/F4: operator calls go to a realm's InternalUrl, which is never published to clients.
/// </summary>
public class AccountIdentityTests
{
    private const string Password = "correct-horse-battery";

    private static RegisterRequest Register(string user) => new() { Username = user, Password = Password };
    private static LoginRequest Login(string user) => new() { Username = user, Password = Password };

    // ---- F3: case-insensitive uniqueness ------------------------------------------------------

    [Fact]
    public async Task Register_RejectsUsernameDifferingOnlyInCase()
    {
        using var host = new AuthTestHost();
        Assert.NotNull(await host.Service.RegisterAsync(Register("Benn")));

        Assert.Null(await host.Service.RegisterAsync(Register("bENN")));
        Assert.Equal(1, await host.Db.Users.CountAsync());
    }

    [Fact]
    public async Task Login_IgnoresCase_AndTokenCarriesTheStoredSpelling()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("Benn"));

        var (result, response) = await host.Service.LoginAsync(Login("benn"));

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.Equal("Benn", response!.Username); // realms key characters by this exact string
    }

    [Fact]
    public async Task ChangeUsername_ChangingOnlyTheCase_IsAllowed()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("benn"));

        var (result, response) = await host.Service.ChangeUsernameAsync(
            new ChangeUsernameRequest { Username = "benn", Password = Password, NewUsername = "Benn" });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.Equal("Benn", response!.Username);
        Assert.Empty(host.Db.ReleasedUsernames); // the same name - nothing is freed
    }

    [Fact]
    public async Task ChangeUsername_ToAnotherAccountsNameInDifferentCase_Conflicts()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("Benn"));
        await host.Service.RegisterAsync(Register("alice"));

        var (result, _) = await host.Service.ChangeUsernameAsync(
            new ChangeUsernameRequest { Username = "alice", Password = Password, NewUsername = "BENN" });

        Assert.Equal(AccountUpdateResult.Conflict, result);
    }

    // ---- F6: released usernames stay reserved ------------------------------------------------

    [Fact]
    public async Task Register_NameFreedByDeletion_IsReservedWithinTokenLifetime()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("alice"));
        Assert.Equal(AccountUpdateResult.Success, await host.Service.DeleteAccountAsync(Login("alice")));

        Assert.Null(await host.Service.RegisterAsync(Register("alice")));
        Assert.Null(await host.Service.RegisterAsync(Register("ALICE")));
    }

    [Fact]
    public async Task Register_NameFreedByRename_IsReservedWithinTokenLifetime()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("alice"));
        await host.Service.ChangeUsernameAsync(
            new ChangeUsernameRequest { Username = "alice", Password = Password, NewUsername = "alicia" });

        Assert.Null(await host.Service.RegisterAsync(Register("alice")));
    }

    [Fact]
    public async Task ChangeUsername_ToRecentlyFreedName_Conflicts()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("alice"));
        await host.Service.RegisterAsync(Register("bob"));
        await host.Service.DeleteAccountAsync(Login("alice"));

        var (result, _) = await host.Service.ChangeUsernameAsync(
            new ChangeUsernameRequest { Username = "bob", Password = Password, NewUsername = "alice" });

        Assert.Equal(AccountUpdateResult.Conflict, result);
    }

    [Fact]
    public async Task Reservation_Expires_AfterTheTokenLifetime()
    {
        using var host = new AuthTestHost();
        await host.Service.RegisterAsync(Register("alice"));
        await host.Service.DeleteAccountAsync(Login("alice"));
        host.Db.ReleasedUsernames.Single().ReleasedAt = DateTime.UtcNow.AddHours(-25); // Jwt:ExpirationHours = 24
        await host.Db.SaveChangesAsync();

        Assert.NotNull(await host.Service.RegisterAsync(Register("alice")));
        Assert.Empty(host.Db.ReleasedUsernames); // purged
    }

    // ---- F2/F4: operator calls use InternalUrl, clients never see it --------------------------

    [Fact]
    public async Task AccountDeletion_CallsTheRealmsInternalUrl_WhenConfigured()
    {
        using var host = new AuthTestHost(["https://example.org/luria"], ["http://127.0.0.1:5443/"]);
        await host.Service.RegisterAsync(Register("alice"));

        Assert.Equal(AccountUpdateResult.Success, await host.Service.DeleteAccountAsync(Login("alice")));

        var call = Assert.Single(host.Realms.Requests, r => r.Method == HttpMethod.Delete);
        Assert.Equal("http://127.0.0.1:5443/api/admin/characters/alice", call.Uri.ToString());
    }

    [Fact]
    public async Task AccountDeletion_FallsBackToThePublicUrl_WithoutInternalUrl()
    {
        using var host = new AuthTestHost("https://example.org/luria");
        await host.Service.RegisterAsync(Register("alice"));

        await host.Service.DeleteAccountAsync(Login("alice"));

        Assert.Equal("https://example.org/luria/api/admin/characters/alice",
            Assert.Single(host.Realms.Requests, r => r.Method == HttpMethod.Delete).Uri.ToString());
    }

    [Fact]
    public void PublicRealmList_NeverContainsTheInternalUrl()
    {
        var config = AuthTestHost.BuildConfig(["https://example.org/luria"], ["http://127.0.0.1:5443"]);

        var result = new RealmsController(config).Get().Result as OkObjectResult;

        var realm = Assert.Single(Assert.IsAssignableFrom<IEnumerable<PublicRealm>>(result!.Value));
        Assert.Equal("https://example.org/luria", realm.Url);
        Assert.DoesNotContain("127.0.0.1", System.Text.Json.JsonSerializer.Serialize(result.Value));
    }
}
