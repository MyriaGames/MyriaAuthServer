using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Myria.Server.Auth.Controllers;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// MONO-006 (v0.3): the realm directory lists realms per client. Without a client, only classic
/// realms (what existing WPF/Console builds call); ?client=mono only Mono realms.
/// </summary>
public class RealmDirectoryTests
{
    private static RealmsController Controller()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Realms:0:Id"] = "luria",  ["Realms:0:Name"] = "Luria",  ["Realms:0:Url"] = "https://h/luria",
            ["Realms:1:Id"] = "mono1",  ["Realms:1:Name"] = "Mono",   ["Realms:1:Url"] = "https://h/mono", ["Realms:1:Client"] = "mono",
            ["Realms:2:Id"] = "xervur", ["Realms:2:Name"] = "Xervur", ["Realms:2:Url"] = "https://h/xervur", ["Realms:2:Client"] = "Classic",
            ["Realms:2:InternalUrl"] = "http://127.0.0.1:5002",
        }).Build();
        return new RealmsController(config);
    }

    private static List<PublicRealm> Listed(ActionResult<IEnumerable<PublicRealm>> r) =>
        Assert.IsAssignableFrom<IEnumerable<PublicRealm>>(Assert.IsType<OkObjectResult>(r.Result).Value).ToList();

    [Fact]
    public void WithoutAClient_OnlyClassicRealmsAreListed() =>
        Assert.Equal(new[] { "luria", "xervur" }, Listed(Controller().Get()).Select(r => r.Id));

    [Fact]
    public void ClassicClient_GetsTheSameList() =>
        Assert.Equal(new[] { "luria", "xervur" }, Listed(Controller().Get("classic")).Select(r => r.Id));

    [Fact]
    public void MonoClient_GetsOnlyMonoRealms()
    {
        var only = Assert.Single(Listed(Controller().Get("MONO")));
        Assert.Equal(new PublicRealm("mono1", "Mono", "https://h/mono"), only);
    }

    [Fact]
    public void UnknownClient_GetsNothing() => Assert.Empty(Listed(Controller().Get("other")));
}
