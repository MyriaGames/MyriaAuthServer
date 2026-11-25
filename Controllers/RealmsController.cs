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
        [HttpGet]
        [ProducesResponseType(typeof(IEnumerable<PublicRealm>), StatusCodes.Status200OK)]
        public ActionResult<IEnumerable<PublicRealm>> Get()
        {
            var realms = config.GetSection("Realms").Get<List<RealmDefinition>>() ?? [];
            return Ok(realms.Select(r => new PublicRealm(r.Id, r.Name, r.Url)));
        }
    }
}
