using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>A 0.2.27 client logged in against the 0.2.31 servers (2026-11-29): outdated game logins
/// are refused, while the website's account page (same API, from a browser) keeps working.</summary>
public class ClientVersionGateTests
{
    private static readonly Version Required = ClientVersionGate.Parse("0.2.32")!;
    private const string Browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

    [Theory]
    [InlineData("0.2.31", null, true)]        // outdated game client
    [InlineData(null, null, true)]            // game client before 0.2.32 (no header, no user agent)
    [InlineData("0.2.32", null, false)]
    [InlineData("0.3.1", null, false)]
    [InlineData(null, Browser, false)]        // website account page
    [InlineData("0.2.20", Browser, true)]     // a header always counts
    public void Login(string? clientVersion, string? userAgent, bool refused) =>
        Assert.Equal(refused, ClientVersionGate.Refuses("POST", "/api/auth/login", clientVersion, userAgent, Required));

    [Theory]
    [InlineData("0.3.0", "mono", false)]      // Myria World: own version line, its realm gates it (MONO-013)
    [InlineData(null, "MONO", false)]
    [InlineData("0.2.31", "classic", true)]   // any other client value is the classic rule
    [InlineData("0.2.31", null, true)]
    public void MonoLogins_AreNotGatedByTheClassicVersion(string? clientVersion, string? client, bool refused) =>
        Assert.Equal(refused, ClientVersionGate.Refuses("POST", "/api/auth/login", clientVersion, null, Required, client));

    [Theory]
    [InlineData("POST", "/api/auth/register")]
    [InlineData("DELETE", "/api/auth/account")]
    [InlineData("PUT", "/api/auth/username")]
    [InlineData("GET", "/api/realms")]
    [InlineData("GET", "/api/auth/login")]
    public void OnlyTheLoginIsGated(string method, string path) =>
        Assert.False(ClientVersionGate.Refuses(method, path, null, null, Required));
}
