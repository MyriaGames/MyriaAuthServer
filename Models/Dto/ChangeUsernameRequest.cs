using System.ComponentModel.DataAnnotations;

namespace Myria.Server.Auth.Models.Dto
{
    public class ChangeUsernameRequest
    {
        [Required]
        public string Username { get; set; } = string.Empty;

        [Required, MaxLength(128)]
        public string Password { get; set; } = string.Empty;

        // ASCII only (user decision 2026-11-29): with Unicode letters, names differing only in
        // non-ASCII case ("Émile"/"émile") passed the unique check (SQLite NOCASE folds ASCII only)
        // but were treated as the same name everywhere the server compares OrdinalIgnoreCase.
        [Required, MinLength(3), MaxLength(50), RegularExpression(@"^[A-Za-z0-9_-]+$")]
        public string NewUsername { get; set; } = string.Empty;
    }
}
