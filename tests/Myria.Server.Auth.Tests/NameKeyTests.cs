using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// User decision 2026-11-29: accented letters are allowed in usernames, but a name counts as taken
/// when it only differs from an existing one in accents or case ("Émile" vs "emile").
/// </summary>
public class NameKeyTests
{
    private const string Password = "correct-horse-battery";

    [Theory]
    [InlineData("Émile", "EMILE")]
    [InlineData("émile", "EMILE")]
    [InlineData("Ærøskøbing", "AEROSKOBING")]
    [InlineData("Straße", "STRASSE")]
    [InlineData("Łukasz", "LUKASZ")]
    [InlineData("plain_name-1", "PLAIN_NAME-1")]
    public void Key_DropsAccents_AndFoldsCase(string name, string key) =>
        Assert.Equal(key, NameKey.For(name));

    [Theory]
    [InlineData("emile")]
    [InlineData("EMILE")]
    [InlineData("Émile")]
    [InlineData("Èmîle")]
    public async Task Register_RefusesANameThatOnlyDiffersInAccentsOrCase(string second)
    {
        using var host = new AuthTestHost();
        Assert.NotNull(await host.Service.RegisterAsync(new RegisterRequest { Username = "émile", Password = Password }));

        Assert.Null(await host.Service.RegisterAsync(new RegisterRequest { Username = second, Password = Password }));
    }

    [Fact]
    public async Task Register_AllowsAccentedNames_AndKeepsTheirSpelling()
    {
        using var host = new AuthTestHost();

        Assert.NotNull(await host.Service.RegisterAsync(new RegisterRequest { Username = "Zoë", Password = Password }));

        var user = host.Db.Users.Single();
        Assert.Equal("Zoë", user.Username);
        Assert.Equal("ZOE", user.UsernameKey);
    }

    [Fact]
    public async Task Rename_ToAnotherAccountsNameWithDifferentAccents_IsAConflict()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("Zoe", Password);
        await host.SeedUserAsync("alice", Password);

        var (result, _) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "alice", Password = Password, NewUsername = "Zoë"
        });

        Assert.Equal(AccountUpdateResult.Conflict, result);
    }

    [Fact]
    public async Task Rename_AddingAnAccentToTheOwnName_IsAllowed()
    {
        using var host = new AuthTestHost("https://realm-a.test");
        await host.SeedUserAsync("Zoe", Password);

        var (result, _) = await host.Service.ChangeUsernameAsync(new ChangeUsernameRequest
        {
            Username = "Zoe", Password = Password, NewUsername = "Zoë"
        });

        Assert.Equal(AccountUpdateResult.Success, result);
        Assert.Equal("Zoë", host.Db.Users.Single().Username);
        Assert.Equal("ZOE", host.Db.Users.Single().UsernameKey);
    }
}
