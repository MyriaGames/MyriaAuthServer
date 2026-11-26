using System.ComponentModel.DataAnnotations;
using Myria.Server.Auth.Models.Dto;
using Myria.Server.Auth.Services;
using Xunit;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Security review 2026-11-25, A07 F2: common passwords and passwords containing the username are
/// refused wherever a password is chosen; guessing one account from many addresses is slowed down
/// without ever locking its owner out.
/// </summary>
public class PasswordPolicyAndGuessThrottleTests
{
    private const string Password = "correct-horse-battery";

    private static List<ValidationResult> Validate(object model)
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(model, new ValidationContext(model), results, validateAllProperties: true);
        return results;
    }

    // ── Policy ─────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("password")]
    [InlineData("12345678")]
    [InlineData("Password1")]   // case-insensitive
    [InlineData("passwort1")]   // German entries are on the list too
    [InlineData("qwertzuiop")]
    public void CommonPasswords_AreRefused(string password) =>
        Assert.Equal(PasswordPolicy.CommonPasswordMessage, PasswordPolicy.Problem(password, "alice"));

    [Theory]
    [InlineData("alice-rocks-2026")]
    [InlineData("my ALICE password")]
    public void PasswordContainingTheUsername_IsRefused(string password) =>
        Assert.Equal(PasswordPolicy.ContainsUsernameMessage, PasswordPolicy.Problem(password, "Alice"));

    [Theory]
    [InlineData("correct-horse-battery")]
    [InlineData("tisch lampe wolke")]
    public void UncommonPasswords_AreAccepted(string password) =>
        Assert.Null(PasswordPolicy.Problem(password, "alice"));

    [Fact]
    public void Register_WithCommonPassword_IsAValidationErrorOnPassword()
    {
        var error = Assert.Single(Validate(new RegisterRequest { Username = "alice", Password = "iloveyou1" }));
        Assert.Equal([nameof(RegisterRequest.Password)], error.MemberNames);
    }

    [Fact]
    public void Register_WithPasswordContainingUsername_IsRefused() =>
        Assert.NotEmpty(Validate(new RegisterRequest { Username = "dragonslayer", Password = "dragonslayer99" }));

    [Fact]
    public void ChangePassword_ToCommonPassword_IsAValidationErrorOnNewPassword()
    {
        var error = Assert.Single(Validate(new ChangePasswordRequest
            { Username = "alice", OldPassword = Password, NewPassword = "sunshine1" }));
        Assert.Equal([nameof(ChangePasswordRequest.NewPassword)], error.MemberNames);
    }

    [Fact]
    public void ResetConfirm_ToCommonPassword_IsRefused() =>
        Assert.NotEmpty(Validate(new PasswordResetConfirmDto { Token = "t", NewPassword = "football1" }));

    [Fact]
    public async Task ResetConfirm_ToPasswordContainingUsername_IsRefused_AndTheLinkStaysUsable()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);
        var (_, link) = await host.Service.IssueResetLinkForUserAsync("alice");
        var token = link!.Url[(link.Url.IndexOf("token=") + 6)..];

        Assert.Equal(AccountUpdateResult.WeakPassword, await host.Service.ConfirmPasswordResetAsync(token, "alice-new-pass"));
        Assert.Equal(AccountUpdateResult.Success, await host.Service.ConfirmPasswordResetAsync(token, "another-long-password"));
    }

    // ── Per-account guessing friction ─────────────────────────────────────

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 11, 25, 20, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static LoginRequest Login(string user, string pw) => new() { Username = user, Password = pw };

    [Fact]
    public async Task Throttle_BelowTheThreshold_DoesNotPause()
    {
        var pauses = 0;
        var throttle = new AccountGuessThrottle(new ManualClock(), _ => { pauses++; return Task.CompletedTask; });

        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
        {
            using var turn = await throttle.EnterAsync("alice");
            throttle.RecordFailure("alice");
        }

        Assert.Equal(0, pauses);
    }

    [Fact]
    public async Task Throttle_AfterTheThreshold_PausesEveryAttempt_ForThatAccountOnly()
    {
        var pauses = new List<TimeSpan>();
        var throttle = new AccountGuessThrottle(new ManualClock(), d => { pauses.Add(d); return Task.CompletedTask; });
        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
            throttle.RecordFailure("alice");

        using (await throttle.EnterAsync("ALICE")) { }   // same account, any spelling
        using (await throttle.EnterAsync("bob")) { }

        Assert.Equal([AccountGuessThrottle.Pause], pauses);
    }

    [Fact]
    public async Task Throttle_FailuresOlderThanTheWindow_StopCounting()
    {
        var clock = new ManualClock();
        var pauses = 0;
        var throttle = new AccountGuessThrottle(clock, _ => { pauses++; return Task.CompletedTask; });
        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
            throttle.RecordFailure("alice");

        clock.Now += AccountGuessThrottle.Window + TimeSpan.FromSeconds(1);
        using (await throttle.EnterAsync("alice")) { }

        Assert.Equal(0, pauses);
    }

    [Fact]
    public async Task Throttle_HandlesSlowedAttemptsOneAtATime_AndRefusesBeyondTheQueueLimit()
    {
        var release = new TaskCompletionSource();
        var throttle = new AccountGuessThrottle(new ManualClock(), _ => release.Task);
        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
            throttle.RecordFailure("alice");

        // MaxWaiting attempts queue up (each one waits for its pause); the next one is refused at once.
        var queued = Enumerable.Range(0, AccountGuessThrottle.MaxWaiting).Select(_ => throttle.EnterAsync("alice")).ToList();
        Assert.Null(await throttle.EnterAsync("alice"));
        Assert.All(queued, t => Assert.False(t.IsCompleted));

        release.SetResult();
        foreach (var t in queued)
        {
            var turn = await t;          // completes one by one as each previous turn is disposed
            Assert.NotNull(turn);
            turn!.Dispose();
        }
    }

    [Fact]
    public async Task ManyFailedLogins_FromAnywhere_ThenTheRightPassword_StillLogsIn()
    {
        using var host = new AuthTestHost();
        await host.SeedUserAsync("alice", Password);

        for (var i = 0; i < AccountGuessThrottle.Threshold + 3; i++)
            Assert.Equal(AccountUpdateResult.InvalidCredentials, (await host.Service.LoginAsync(Login("alice", $"guess-{i}-xyz"))).Result);

        Assert.Equal(AccountUpdateResult.Success, (await host.Service.LoginAsync(Login("alice", Password))).Result);
    }

    [Theory]
    [InlineData("alice")]    // exists
    [InlineData("nobody")]   // doesn't - must look exactly the same
    public async Task FullQueue_AnswersTooManyAttempts_ForRealAndUnknownNames(string username)
    {
        var release = new TaskCompletionSource();
        using var host = new AuthTestHost(new AccountGuessThrottle(TimeProvider.System, _ => release.Task));
        await host.SeedUserAsync("alice", Password);
        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
            host.Throttle.RecordFailure(username);

        var queued = Enumerable.Range(0, AccountGuessThrottle.MaxWaiting).Select(_ => host.Throttle.EnterAsync(username)).ToList();

        Assert.Equal(AccountUpdateResult.TooManyAttempts, (await host.Service.LoginAsync(Login(username, "guess-xyz-1"))).Result);
        Assert.Equal(AccountUpdateResult.TooManyAttempts, await host.Service.DeleteAccountAsync(Login(username, "guess-xyz-1")));

        release.SetResult();
        foreach (var t in queued) (await t)?.Dispose();
    }

    [Fact]
    public async Task ASuccessfulLogin_ResetsTheCounter()
    {
        var pauses = 0;
        using var host = new AuthTestHost(new AccountGuessThrottle(TimeProvider.System, _ => { pauses++; return Task.CompletedTask; }));
        await host.SeedUserAsync("alice", Password);
        for (var i = 0; i < AccountGuessThrottle.Threshold; i++)
            await host.Service.LoginAsync(Login("alice", $"guess-{i}-xyz"));

        await host.Service.LoginAsync(Login("alice", Password)); // paused once, succeeds, resets
        await host.Service.LoginAsync(Login("alice", Password)); // no pause any more

        Assert.Equal(1, pauses);
    }
}
