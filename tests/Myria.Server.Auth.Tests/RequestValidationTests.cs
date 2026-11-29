using System.ComponentModel.DataAnnotations;
using Myria.Server.Auth.Models.Dto;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// The DataAnnotations on the request DTOs are the only thing enforcing username/password shape —
/// AuthService itself never re-checks them, it trusts [ApiController] model validation to have
/// rejected bad input first. That makes these attributes load-bearing security controls rather
/// than cosmetic hints:
///
///  - the username character allowlist is what stops path traversal, because the username becomes
///    a save-file path segment on the client (see RegisterRequest's remarks);
///  - the password length cap is what stops an unauthenticated caller from driving CPU exhaustion
///    through 200k-iteration PBKDF2-SHA512 with a multi-megabyte "password".
///
/// Deleting or loosening an attribute would silently reopen those holes with no other test
/// failing, so they're pinned here directly.
///
/// Known gap, deliberately not asserted: the allowlist permits Windows reserved device names
/// ("CON", "PRN", "NUL", "COM1", ...), which are legal here but cannot be used as a filename on
/// a Windows client. Whether that actually breaks anything depends on how the client derives a
/// save path from the username — RegisterRequest's remarks point at a "SafeFileName" helper in
/// Myria.Lib that no longer exists under that name. Worth confirming before adding a rule.
/// </summary>
public class RequestValidationTests
{
    private static List<ValidationResult> Validate(object model)
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(model, new ValidationContext(model), results, validateAllProperties: true);
        return results;
    }

    private static bool IsValid(object model) => Validate(model).Count == 0;

    private static RegisterRequest Register(string username, string password = "valid-password")
        => new() { Username = username, Password = password };

    [Theory]
    [InlineData("alice")]
    [InlineData("Alice_1")]
    [InlineData("alice-bob")]
    [InlineData("Ärger")]      // Unicode letters are allowed (\p{L}); "taken" is decided on NameKey
    [InlineData("玩家一")]      // ...including non-Latin scripts
    public void Register_AcceptsAllowedUsernames(string username)
    {
        Assert.True(IsValid(Register(username)));
    }

    [Theory]
    [InlineData("../etc/passwd")]      // path traversal
    [InlineData("..\\..\\windows")]    // path traversal, Windows separators
    [InlineData("alice/bob")]          // any separator at all
    [InlineData("alice.bob")]          // dots would allow ".." to be assembled
    [InlineData("alice bob")]          // spaces
    [InlineData("alice:bob")]          // NTFS alternate data stream
    [InlineData("ab")]                 // below MinLength(3)
    [InlineData("")]                   // Required
    public void Register_RejectsUsernamesThatCouldEscapeASavePath(string username)
    {
        Assert.False(IsValid(Register(username)));
    }

    [Fact]
    public void Register_RejectsUsernameLongerThanFiftyCharacters()
    {
        Assert.False(IsValid(Register(new string('a', 51))));
        Assert.True(IsValid(Register(new string('a', 50))));
    }

    [Theory]
    [InlineData("short")]              // below MinLength(8)
    [InlineData("")]                   // Required
    public void Register_RejectsWeakOrMissingPasswords(string password)
    {
        Assert.False(IsValid(Register("alice", password)));
    }

    /// <summary>128 chars is the documented cap on PBKDF2 input; one more must be refused.</summary>
    [Fact]
    public void Register_RejectsPasswordLongerThanTheHashingCap()
    {
        Assert.False(IsValid(Register("alice", new string('p', 129))));
        Assert.True(IsValid(Register("alice", new string('p', 128))));
    }

    [Fact]
    public void Login_CapsPasswordLengthToBoundHashingCost()
    {
        Assert.False(IsValid(new LoginRequest { Username = "alice", Password = new string('p', 129) }));
        Assert.True(IsValid(new LoginRequest { Username = "alice", Password = new string('p', 128) }));
    }

    /// <summary>
    /// The new username lands in exactly the same places as a registered one (save paths, realm
    /// rename calls), so it must be held to the same allowlist — not a looser one.
    /// </summary>
    [Theory]
    [InlineData("../etc/passwd")]
    [InlineData("alice/bob")]
    [InlineData("ab")]
    public void ChangeUsername_HoldsTheNewNameToTheSameAllowlist(string newUsername)
    {
        Assert.False(IsValid(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = "valid-password",
            NewUsername = newUsername
        }));
    }

    [Fact]
    public void ChangeUsername_AcceptsAWellFormedRename()
    {
        Assert.True(IsValid(new ChangeUsernameRequest
        {
            Username = "alice",
            Password = "valid-password",
            NewUsername = "alicia"
        }));
    }

    [Fact]
    public void ChangePassword_RequiresTheNewPasswordToMeetTheMinimum()
    {
        Assert.False(IsValid(new ChangePasswordRequest
        {
            Username = "alice",
            OldPassword = "valid-password",
            NewPassword = "short"
        }));
    }

    [Theory]
    [InlineData("alice@example.org", true)]
    [InlineData("", false)]              // the operator needs a way to reply
    [InlineData("not-an-email", false)]
    public void ResetRequest_RequiresAContactEmail(string email, bool valid)
    {
        Assert.Equal(valid, IsValid(new PasswordResetRequestDto { Username = "alice", Email = email }));
    }

    // Security review 2026-11-26, A05 F2: the address ends up in a mailto: link on the admin site, so
    // anything that could add recipients, a subject or a body there must be refused.
    [Theory]
    [InlineData("benn.r+myria@gmail.com", true)]
    [InlineData("jörg_müller@beispiel-firma.at", true)]
    [InlineData("a@mail.co.uk", true)]
    [InlineData("benn@gmail.com?cc=attacker%40evil.example", false)]
    [InlineData("x@y.org?bcc=a%40b.org&subject=Reset&body=Hi", false)]
    [InlineData("benn@gmail.com&cc=z%40evil.example", false)]
    [InlineData("a b@c.de", false)]
    [InlineData("\"quoted\"@example.org", false)]
    [InlineData("name@localhost", false)]
    public void ResetRequest_ContactEmail_MustBeOnePlainAddress(string email, bool valid)
    {
        Assert.Equal(valid, IsValid(new PasswordResetRequestDto { Username = "alice", Email = email }));
    }

    [Fact]
    public void ResetRequest_CapsTheContactEmailLength()
    {
        var email = new string('a', 250) + "@x.de";
        Assert.False(IsValid(new PasswordResetRequestDto { Username = "alice", Email = email }));
    }

    [Fact]
    public void AdminResetPassword_RequiresTheNewPasswordToMeetTheMinimum()
    {
        Assert.False(IsValid(new AdminResetPasswordRequest
        {
            Username = "alice",
            NewPassword = "short"
        }));
    }
}
