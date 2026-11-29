using System.ComponentModel.DataAnnotations;

namespace Myria.Server.Auth.Models.Dto
{
    public class RegisterRequest : IValidatableObject
    {
        // Letters/digits/underscore/hyphen only - this username is also used as a segment of a
        // locally-constructed save-file path on the client (see Myria.Lib's SafeFileName), so
        // rejecting path-traversal/invalid-filename characters here (rather than relying on the
        // client to sanitize) removes the actual root cause instead of just the symptom.
        // ASCII only (user decision 2026-11-29): with Unicode letters, names differing only in
        // non-ASCII case ("Émile"/"émile") passed the unique check (SQLite NOCASE folds ASCII only)
        // but were treated as the same name everywhere the server compares OrdinalIgnoreCase.
        [Required, MinLength(3), MaxLength(50), RegularExpression(@"^[A-Za-z0-9_-]+$")]
        public string Username { get; set; } = string.Empty;

        // Upper bound caps how much text gets fed into PBKDF2-SHA512 (200k iterations) per
        // request, so an attacker can't drive CPU exhaustion by POSTing a multi-MB "password".
        [Required, MinLength(8), MaxLength(128)]
        public string Password { get; set; } = string.Empty;

        // Not a common password, not containing the username (Services/PasswordPolicy). Reported as a
        // normal validation error on "Password", which every client already shows to the user.
        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            if (Services.PasswordPolicy.Problem(Password, Username) is { } problem)
                yield return new ValidationResult(problem, [nameof(Password)]);
        }
    }
}
