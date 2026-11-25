using System.ComponentModel.DataAnnotations;

namespace Myria.Server.Auth.Models
{
    // A username freed by an account rename or deletion. Realms identify players by the username in
    // the token (no call back to this service), and tokens stay valid for Jwt:ExpirationHours - so if
    // the name could be re-registered at once, the previous owner's still-valid token would control
    // the new owner's characters. The name stays reserved for that long (security review
    // 2026-11-25, A01 F6); rows older than that are purged on the next check.
    public class ReleasedUsername
    {
        [Key, MaxLength(50)]
        public string Username { get; set; } = string.Empty;

        public DateTime ReleasedAt { get; set; } = DateTime.UtcNow;
    }
}
