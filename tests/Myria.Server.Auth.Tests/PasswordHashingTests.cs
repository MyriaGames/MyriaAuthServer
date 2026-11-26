using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Myria.Server.Auth.Models;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Security review 2026-11-26, A04 F3: password hashes say how they were made, so the work factor can be
/// raised; hashes from before (plain "salt:hash", 200 000 iterations) keep working and upgrade on login.
/// </summary>
public class PasswordHashingTests
{
    private const string Pepper = "test-pepper";                 // = AuthTestHost.BuildConfig
    private const string Password = "correct horse battery staple";

    // Exactly what AuthService stored before the change.
    private static string LegacyHash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password + Pepper), salt,
            PasswordHashing.LegacyIterations, HashAlgorithmName.SHA512, 32);
        return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }

    [Fact]
    public void NewHash_CarriesSchemeAndIterations()
    {
        var stored = PasswordHashing.Hash(Password, Pepper);
        Assert.StartsWith($"pbkdf2-sha512${PasswordHashing.CurrentIterations}$", stored);
        Assert.True(PasswordHashing.Verify(Password, stored, Pepper, out var rehash));
        Assert.False(rehash);
    }

    [Fact]
    public void CurrentIterations_MeetOwaspRecommendation() =>
        Assert.True(PasswordHashing.CurrentIterations >= 210_000);

    [Fact]
    public void LegacyHash_StillVerifies_AndAsksForARehash()
    {
        Assert.True(PasswordHashing.Verify(Password, LegacyHash(Password), Pepper, out var rehash));
        Assert.True(rehash);
    }

    [Fact]
    public void WrongPassword_FailsForBothFormats()
    {
        Assert.False(PasswordHashing.Verify("wrong", PasswordHashing.Hash(Password, Pepper), Pepper, out _));
        Assert.False(PasswordHashing.Verify("wrong", LegacyHash(Password), Pepper, out _));
    }

    [Fact]
    public void WrongPepper_Fails() =>
        Assert.False(PasswordHashing.Verify(Password, PasswordHashing.Hash(Password, Pepper), "other-pepper", out _));

    [Fact]
    public void OlderIterationCount_InNewFormat_AsksForARehash()
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Password + Pepper), salt, 200_000,
            HashAlgorithmName.SHA512, 32);
        var stored = $"pbkdf2-sha512$200000${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
        Assert.True(PasswordHashing.Verify(Password, stored, Pepper, out var rehash));
        Assert.True(rehash);
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("not-base64:also-not")]
    [InlineData("pbkdf2-sha512$abc$AAAA$AAAA")]
    [InlineData("pbkdf2-sha512$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]   // too few iterations
    [InlineData("md5$210000$AAAA$AAAA")]
    public void MalformedOrWeakStoredValue_IsRefused(string stored) =>
        Assert.False(PasswordHashing.Verify(Password, stored, Pepper, out _));

    [Fact]
    public void DummyHash_MatchesNothing() =>
        Assert.False(PasswordHashing.Verify("", PasswordHashing.Dummy, Pepper, out _));

    [Fact]
    public async Task LegacyAccount_LogsIn_AndIsUpgradedToTheNewFormat()
    {
        using var host = new AuthTestHost();
        var legacy = LegacyHash(Password);
        host.Db.Users.Add(new User { Username = "oldtimer", PasswordHash = legacy });
        await host.Db.SaveChangesAsync();

        Assert.NotNull(await host.LoginAsync(new LoginRequest { Username = "oldtimer", Password = Password }));

        var stored = (await host.Db.Users.AsNoTracking().SingleAsync(u => u.Username == "oldtimer")).PasswordHash;
        Assert.StartsWith($"pbkdf2-sha512${PasswordHashing.CurrentIterations}$", stored);
        // and the upgraded hash keeps working
        Assert.NotNull(await host.LoginAsync(new LoginRequest { Username = "oldtimer", Password = Password }));
    }

    [Fact]
    public async Task FailedLogin_DoesNotTouchALegacyHash()
    {
        using var host = new AuthTestHost();
        var legacy = LegacyHash(Password);
        host.Db.Users.Add(new User { Username = "oldtimer", PasswordHash = legacy });
        await host.Db.SaveChangesAsync();

        Assert.Null(await host.LoginAsync(new LoginRequest { Username = "oldtimer", Password = "wrong-password-1" }));
        Assert.Equal(legacy, (await host.Db.Users.AsNoTracking().SingleAsync(u => u.Username == "oldtimer")).PasswordHash);
    }
}
