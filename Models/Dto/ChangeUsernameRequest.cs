using System.ComponentModel.DataAnnotations;

namespace Myria.Server.Auth.Models.Dto
{
    public class ChangeUsernameRequest
    {
        [Required]
        public string Username { get; set; } = string.Empty;

        [Required, MaxLength(128)]
        public string Password { get; set; } = string.Empty;

        // Unicode letters are allowed; whether a name is taken is decided on its NameKey (accents
        // removed, case folded), so "Émile" and "emile" can't both exist.
        [Required, MinLength(3), MaxLength(50), RegularExpression(@"^[\p{L}\p{N}_-]+$")]
        public string NewUsername { get; set; } = string.Empty;
    }
}
