using Microsoft.AspNetCore.Mvc;
using Myria.Server.Auth.Models;

namespace Myria.Server.Auth.Controllers
{
    /// <summary>What game clients and the website see of a realm - never its InternalUrl.</summary>
    public record PublicRealm(string Id, string Name, string Url);

    [ApiController]
    [Route("api/[controller]")]
    public class RealmsController(IConfiguration config) : ControllerBase
    {
        // Static realm directory only — this is discovery, not a health check.
        // Each realm's own /api/status is polled directly by clients for
        // online/character-count, since only the realm itself knows that.
        //
        // GET /api/realms             -> classic realms (WPF/Console; what existing builds call)
        // GET /api/realms?client=mono -> Mono realms. An unknown client gets an empty list.
        [HttpGet]
        [ProducesResponseType(typeof(IEnumerable<PublicRealm>), StatusCodes.Status200OK)]
        public ActionResult<IEnumerable<PublicRealm>> Get([FromQuery] string? client = null)
        {
            string forClient = string.IsNullOrWhiteSpace(client) ? RealmDefinition.ClassicClient : client.Trim();
            var realms = config.GetSection("Realms").Get<List<RealmDefinition>>() ?? [];
            return Ok(realms.Where(r => r.IsListedFor(forClient)).Select(r => new PublicRealm(r.Id, r.Name, r.Url)));
        }
    }
}
