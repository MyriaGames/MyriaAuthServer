using System.ComponentModel.DataAnnotations;

namespace Myria.Server.Auth.Models.Dto
{
    public class ChangePasswordRequest : IValidatableObject
    {
        [Required]
        public string Username { get; set; } = string.Empty;

        [Required, MaxLength(128)]
        public string OldPassword { get; set; } = string.Empty;

        [Required, MinLength(8), MaxLength(128)]
        public string NewPassword { get; set; } = string.Empty;

        // Same rules as registration (Services/PasswordPolicy).
        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            if (Services.PasswordPolicy.Problem(NewPassword, Username) is { } problem)
                yield return new ValidationResult(problem, [nameof(NewPassword)]);
        }
    }
}
