using System.ComponentModel.DataAnnotations;

namespace Myria.Server.Auth.Models.Dto
{
    public record AdminUserDto(int Id, string Username, DateTime CreatedAt, bool MustChangePassword, int OpenResetRequests);

    /// <summary>Status is Pending, Issued, Expired, Used or Dismissed (Expired is derived, not stored).</summary>
    public record PasswordResetDto(
        int Id, string Username, DateTime RequestedAt, string Status,
        DateTime? IssuedAt, DateTime? ExpiresAt, DateTime? UsedAt, string? ContactEmail);

    public record IssuedResetLink(int RequestId, string Username, string Url, DateTime ExpiresAt);

    public class SetMustChangePasswordRequest
    {
        public bool Required { get; set; } = true;
    }

    public class IssueResetLinkRequest
    {
        [Range(5, 1440)]
        public int? ValidMinutes { get; set; }
    }

    public class PasswordResetRequestDto
    {
        [Required, MaxLength(50)]
        public string Username { get; set; } = string.Empty;

        // Contact address for the operator - stored on the reset request only, never on the account.
        [Required, EmailAddress, MaxLength(254)]
        public string Email { get; set; } = string.Empty;
    }

    public class PasswordResetConfirmDto : IValidatableObject
    {
        [Required, MaxLength(200)]
        public string Token { get; set; } = string.Empty;

        [Required, MinLength(8), MaxLength(128)]
        public string NewPassword { get; set; } = string.Empty;

        // The common-password half of Services/PasswordPolicy; the username isn't known until the
        // token is looked up, so AuthService.ConfirmPasswordResetAsync checks that half.
        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            if (Services.PasswordPolicy.Problem(NewPassword, null) is { } problem)
                yield return new ValidationResult(problem, [nameof(NewPassword)]);
        }
    }
}
