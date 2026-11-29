using System.IdentityModel.Tokens.Jwt;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Covers AuthService's account lifecycle: registration, login, and the credential-verified
/// mutations (delete / rename / password change). The cross-realm fan-out in delete and rename
/// is the riskiest part — a bug there orphans characters or leaves accounts un-renamed on a
/// realm — so those branches get the most attention here.
/// </summary>
public class AuthServiceTests
{
    private const string Password = "correct-horse-battery";

    [Fact]
    public async Task Register_ReturnsTokenForNewUsername()
    {
        using var host = new AuthTestHost();

        var result = await host.Service.RegisterAsync(new RegisterRequest
        {
            Username = "alice",
            Password = Password
        });

        Assert.NotNull(result);
        Assert.Equal("alice", result!.Username);
        Assert.NotEmpty(result.Token);
    }

    [Fact]
    public async Task Register_RejectsDuplicateUsername()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var duplicate = await host.Service.RegisterAsync(new RegisterRequest
        {
            Username = "alice",
            Password = "a-completely-different-password"
        });

        Assert.Null(duplicate);
        Assert.Equal(1, host.Db.Users.Count());
    }

    /// <summary>
    /// The stored value must be a salted PBKDF2 digest, never the password itself. Also pins the
    /// "salt:hash" shape VerifyPassword parses — if HashPassword's format ever changes without
    /// VerifyPassword following, every existing account silently stops being able to log in.
    /// </summary>
    [Fact]
    public async Task Register_StoresSaltedHashNotThePlaintextPassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var stored = host.Db.Users.Single().PasswordHash;

        Assert.DoesNotContain(Password, stored);
        // scheme$iterations$salt$hash (versioned since security review 2026-11-26, A04 F3)
        var parts = stored.Split('$');
        Assert.Equal(4, parts.Length);
        Assert.Equal("pbkdf2-sha512", parts[0]);
    }

    /// <summary>Two accounts sharing a password must not share a hash, or the salt isn't doing its job.</summary>
    [Fact]
    public async Task Register_UsesADistinctSaltPerAccount()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        await host.SeedUserAsync("bob", Password);

        var hashes = host.Db.Users.Select(u => u.PasswordHash).ToList();

        Assert.Equal(2, hashes.Distinct().Count());
    }

    [Fact]
    public async Task Login_SucceedsWithCorrectPassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var result = await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        });

        Assert.NotNull(result);
        Assert.Equal("alice", result!.Username);
    }

    [Fact]
    public async Task Login_FailsWithWrongPassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var result = await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = "wrong-password"
        });

        Assert.Null(result);
    }

    [Fact]
    public async Task Login_FailsForUnknownUsername()
    {
        using var host = new AuthTestHost();

        var result = await host.LoginAsync(new LoginRequest
        {
            Username = "nobody",
            Password = Password
        });

        Assert.Null(result);
    }

    /// <summary>
    /// Passwords are case-sensitive. Guards against someone "helpfully" adding a case-insensitive
    /// comparison, which would shrink the search space enormously.
    /// </summary>
    [Fact]
    public async Task Login_IsCaseSensitiveOnPassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var result = await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password.ToUpperInvariant()
        });

        Assert.Null(result);
    }

    /// <summary>
    /// The token has to carry the username in UniqueName: every realm keys Character.UserId off
    /// that claim, so if it goes missing or holds the wrong value, a player loads nobody's
    /// characters (or somebody else's).
    /// </summary>
    [Fact]
    public async Task Login_IssuesTokenCarryingTheUsernameClaim()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var result = await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        });

        var token = new JwtSecurityTokenHandler().ReadJwtToken(result!.Token);

        Assert.Equal("alice", token.Claims.Single(c => c.Type == JwtRegisteredClaimNames.UniqueName).Value);
        Assert.Equal("myria-tests", token.Issuer);
    }

    // ---- Account deletion (GDPR Art. 17) -------------------------------------------------

    [Fact]
    public async Task DeleteAccount_RemovesUserAndCallsEveryRealm()
    {
        using var host = new AuthTestHost("https://realm-a.test", "https://realm-b.test");
        await host.SeedUserAsync("alice", Password);

        var result = await host.Service.DeleteAccountAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.Empty(host.Db.Users);
        // Every realm deletes the characters first, then the account's tokens are revoked on every
        // realm (v0.2 audit V02-011: a still-valid token could create characters for the next owner).
        Assert.Equal(4, host.Realms.Requests.Count);
        Assert.All(host.Realms.Requests.Take(2), r => Assert.Equal(HttpMethod.Delete, r.Method));
        Assert.All(host.Realms.Requests.Skip(2), r =>
        {
            Assert.Equal(HttpMethod.Post, r.Method);
            Assert.EndsWith("/api/admin/accounts/alice/revoke-sessions", r.Uri.AbsolutePath);
        });
        Assert.All(host.Realms.Requests, r =>
            Assert.Equal(AuthTestHost.TestInternalSecret, r.InternalSecret));
    }

    /// <summary>
    /// Usernames allow Unicode letters and hyphens, and the name goes into the URL path. Without
    /// escaping, a realm would be asked to delete the wrong (or no) character.
    /// </summary>
    [Fact]
    public async Task DeleteAccount_EscapesTheUsernameInTheRealmUrl()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("älice-1", Password);

        await host.Service.DeleteAccountAsync(new LoginRequest
        {
            Username = "älice-1",
            Password = Password
        });

        var uri = host.Realms.Requests.Single(r => r.Method == HttpMethod.Delete).Uri;

        Assert.Equal("/api/admin/characters/%C3%A4lice-1", uri.AbsolutePath);
    }

    [Fact]
    public async Task DeleteAccount_RejectsWrongPasswordAndKeepsTheAccount()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);

        var result = await host.Service.DeleteAccountAsync(new LoginRequest
        {
            Username = "alice",
            Password = "wrong-password"
        });

        Assert.Equal(AccountUpdateResult.InvalidCredentials, result);
        Assert.Equal(1, host.Db.Users.Count());
        Assert.Empty(host.Realms.Requests);
    }

    /// <summary>
    /// The whole point of checking realms first: if one can't be reached, the account row must
    /// survive so the user can retry. Deleting it here would strand their characters forever.
    /// </summary>
    [Fact]
    public async Task DeleteAccount_KeepsTheUserWhenARealmIsUnreachable()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);
        host.Realms.ThrowOnSend = new HttpRequestMessageException();

        var result = await host.Service.DeleteAccountAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        });

        Assert.Equal(AccountUpdateResult.RealmUnreachable, result);
        Assert.Equal(1, host.Db.Users.Count());
    }

    [Fact]
    public async Task DeleteAccount_KeepsTheUserWhenARealmRejectsTheCall()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);
        host.Realms.ResponseStatus = System.Net.HttpStatusCode.InternalServerError;

        var result = await host.Service.DeleteAccountAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        });

        Assert.Equal(AccountUpdateResult.RealmUnreachable, result);
        Assert.Equal(1, host.Db.Users.Count());
    }

    /// <summary>
    /// Fan-out stops at the first failing realm rather than pushing on, so a second realm must
    /// never be contacted once the first one fails.
    /// </summary>
    [Fact]
    public async Task DeleteAccount_StopsAtTheFirstFailingRealm()
    {
        using var host = new AuthTestHost("https://realm-a.test", "https://realm-b.test");
        await host.SeedUserAsync("alice", Password);
        host.Realms.ResponseStatus = System.Net.HttpStatusCode.InternalServerError;

        await host.Service.DeleteAccountAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        });

        Assert.Single(host.Realms.Requests);
    }

    // ---- Username change ------------------------------------------------------------------

    [Fact]
    public async Task ChangeUsername_RenamesTheAccountAndNotifiesRealms()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);

        var (result, response) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = Password,
            NewUsername = "alicia"
        });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.Equal("alicia", host.Db.Users.Single().Username);

        var call = host.Realms.Requests.Single();
        Assert.Equal(HttpMethod.Put, call.Method);
        Assert.Equal("/api/admin/characters/rename", call.Uri.AbsolutePath);
        Assert.Contains("alice", call.Body);
        Assert.Contains("alicia", call.Body);
    }

    /// <summary>
    /// The reissued token must carry the NEW username — the caller's old token still claims the
    /// old one, which no longer matches any character on any realm after the rename.
    /// </summary>
    [Fact]
    public async Task ChangeUsername_ReturnsTokenBoundToTheNewUsername()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);

        var (_, response) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = Password,
            NewUsername = "alicia"
        });

        var token = new JwtSecurityTokenHandler().ReadJwtToken(response!.Token);

        Assert.Equal("alicia", response.Username);
        Assert.Equal("alicia", token.Claims.Single(c => c.Type == JwtRegisteredClaimNames.UniqueName).Value);
    }

    [Fact]
    public async Task ChangeUsername_RejectsANameAlreadyTaken()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);
        await host.SeedUserAsync("bob", Password);

        var (result, response) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = Password,
            NewUsername = "bob"
        });

        Assert.Equal(AccountUpdateResult.Conflict, result);
        Assert.Null(response);
        Assert.Empty(host.Realms.Requests);
    }

    /// <summary>
    /// Renaming to the current name is a no-op that still hands back a valid token. It must not
    /// hit the realms — a rename call with identical old/new names is at best wasted work.
    /// </summary>
    [Fact]
    public async Task ChangeUsername_ToTheSameNameSucceedsWithoutCallingRealms()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);

        var (result, response) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = Password,
            NewUsername = "alice"
        });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.NotNull(response);
        Assert.Empty(host.Realms.Requests);
    }

    [Fact]
    public async Task ChangeUsername_RejectsWrongPassword()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);

        var (result, _) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = "wrong-password",
            NewUsername = "alicia"
        });

        Assert.Equal(AccountUpdateResult.InvalidCredentials, result);
        Assert.Equal("alice", host.Db.Users.Single().Username);
    }

    /// <summary>
    /// Same contract as delete: an unreachable realm must leave the Users table untouched, or the
    /// account and its characters end up under different names.
    /// </summary>
    [Fact]
    public async Task ChangeUsername_KeepsTheOldNameWhenARealmIsUnreachable()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);
        host.Realms.ThrowOnSend = new HttpRequestMessageException();

        var (result, response) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = Password,
            NewUsername = "alicia"
        });

        Assert.Equal(AccountUpdateResult.RealmUnreachable, result);
        Assert.Null(response);
        Assert.Equal("alice", host.Db.Users.Single().Username);
    }

    // ---- Password change ------------------------------------------------------------------

    [Fact]
    public async Task ChangePassword_SwitchesToTheNewPassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var (result, response) = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
        {
            Username = "alice",
            OldPassword = Password,
            NewPassword = "a-brand-new-password"
        });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.NotNull(response);

        Assert.NotNull(await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = "a-brand-new-password"
        }));
        Assert.Null(await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        }));
    }

    [Fact]
    public async Task ChangePassword_RejectsWrongOldPasswordAndLeavesItUnchanged()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var (result, _) = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
        {
            Username = "alice",
            OldPassword = "not-the-old-password",
            NewPassword = "a-brand-new-password"
        });

        Assert.Equal(AccountUpdateResult.InvalidCredentials, result);
        Assert.NotNull(await host.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = Password
        }));
    }

    [Fact]
    public async Task ChangePassword_DoesNotRevealWhetherAnUnknownAccountExists()
    {
        using var host = new AuthTestHost();

        var (result, _) = await host.Service.ChangePasswordAsync(new ChangePasswordRequest
        {
            Username = "nobody",
            OldPassword = Password,
            NewPassword = "a-brand-new-password"
        });

        Assert.Equal(AccountUpdateResult.InvalidCredentials, result);
    }

    // ---- Operator password reset ------------------------------------------------------------

    [Fact]
    public async Task AdminResetPassword_SetsANewUsablePassword()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        var result = await host.Service.AdminResetPasswordAsync("alice", "operator-issued-temp");

        Assert.Equal(AccountUpdateResult.Success, result);
        // The temporary password is accepted - as the password to replace (A07 F4: the next login
        // must change it; see SessionRevocationTests.AdminResetPassword_ForcesAChangeOnNextLogin...).
        var (login, _) = await host.Service.LoginAsync(new LoginRequest
        {
            Username = "alice",
            Password = "operator-issued-temp"
        });
        Assert.Equal(AccountUpdateResult.PasswordChangeRequired, login);
    }

    [Fact]
    public async Task AdminResetPassword_ReportsNotFoundForUnknownAccount()
    {
        using var host = new AuthTestHost();

        var result = await host.Service.AdminResetPasswordAsync("nobody", "operator-issued-temp");

        Assert.Equal(AccountUpdateResult.NotFound, result);
    }
}

/// <summary>Stand-in for the transport failure an unreachable realm produces.</summary>
internal sealed class HttpRequestMessageException() : HttpRequestException("realm unreachable");
