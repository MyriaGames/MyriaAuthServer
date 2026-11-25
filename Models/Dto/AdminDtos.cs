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
        // [EmailAddress] alone only wants one '@' - it let "a@b.org?bcc=x%40evil.org&body=..." through,
        // which the admin site's mailto: link turned into a hidden BCC on the operator's reply
        // (security review 2026-11-26, A05 F2). So: one plain address, nothing else.
        [Required, EmailAddress, MaxLength(254)]
        [RegularExpression(PlainEmailPattern, ErrorMessage = "Please enter a plain email address, e.g. name@example.org.")]
        public string Email { get; set; } = string.Empty;

        // Letters, digits and . _ + - before the '@'; dot-separated labels after it, ending in a letter TLD.
        // No ? & % spaces quotes or brackets. The admin site uses the same pattern before rendering a link.
        public const string PlainEmailPattern = @"^[\p{L}\p{N}._+-]+@([\p{L}\p{N}-]+\.)+\p{L}{2,}$";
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
