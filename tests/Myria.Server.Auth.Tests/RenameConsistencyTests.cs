using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Security review 2026-11-26, A10 F3: an account rename either happens everywhere or nowhere - the
/// auth row is saved first (uncommitted), the realms follow, and a failing realm undoes the others.
/// </summary>
public class RenameConsistencyTests
{
    private const string Password = "correct-horse-battery";

    private static ChangeUsernameRequest Rename(string from, string to) =>
        new() { Username = from, Password = Password, NewUsername = to };

    private static (string Old, string New) Body(FakeRealmHandler.RecordedRequest r)
    {
        var e = JsonDocument.Parse(r.Body!).RootElement;
        return (e.GetProperty("oldUsername").GetString()!, e.GetProperty("newUsername").GetString()!);
    }

    [Fact]
    public async Task OneRealmFailing_RenamesTheOthersBack_AndKeepsTheAccountAsItWas()
    {
        using var host = new AuthTestHost("https://realm-a.test", "https://realm-b.test");
        await host.SeedUserAsync("alice", Password);
        host.Realms.FailingHosts.Add("realm-b.test");

        var (result, token) = await host.Service.ChangeUsernameAsync(Rename("alice", "alicia"));

        Assert.Equal(AccountUpdateResult.RealmUnreachable, result);
        Assert.Null(token);
        var calls = host.Realms.Requests.Where(r => r.Uri.AbsolutePath.EndsWith("/characters/rename")).ToList();
        Assert.Equal(3, calls.Count);
        Assert.Equal(("realm-a.test", ("alice", "alicia")), (calls[0].Uri.Host, Body(calls[0])));
        Assert.Equal(("realm-b.test", ("alice", "alicia")), (calls[1].Uri.Host, Body(calls[1])));
        Assert.Equal(("realm-a.test", ("alicia", "alice")), (calls[2].Uri.Host, Body(calls[2])));   // undone

        // The account is unchanged, the old name still logs in, the new one is neither taken nor reserved.
        Assert.NotNull(await host.LoginAsync(new LoginRequest { Username = "alice", Password = Password }));
        Assert.False(await host.Db.Users.AnyAsync(u => u.Username == "alicia"));
        Assert.NotNull(await host.Service.RegisterAsync(new RegisterRequest { Username = "alicia", Password = "another-long-password" }));
    }

    [Fact]
    public async Task Success_IsCommitted()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("alice", Password);

        var (result, _) = await host.Service.ChangeUsernameAsync(Rename("alice", "alicia"));

        Assert.Equal(AccountUpdateResult.Success, result);
        using var other = new Myria.Server.Auth.Data.AuthDbContext(
            new DbContextOptionsBuilder<Myria.Server.Auth.Data.AuthDbContext>().UseSqlite(host.Db.Database.GetDbConnection()).Options);
        Assert.True(await other.Users.AnyAsync(u => u.Username == "alicia"));
    }
}
