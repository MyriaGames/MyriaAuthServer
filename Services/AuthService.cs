using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Myria.Server.Auth.Data;
using Myria.Server.Auth.Models;
using Myria.Server.Auth.Models.Dto;

namespace Myria.Server.Auth.Services
{
    public enum AccountUpdateResult
    {
        Success,
        InvalidCredentials,
        Conflict,
        RealmUnreachable,
        NotFound,
        /// <summary>Credentials were right, but an operator flagged the account for a forced password change.</summary>
        PasswordChangeRequired,
        /// <summary>Password-reset link is unknown, expired, already used or superseded.</summary>
        InvalidToken,
        /// <summary>The new password breaks PasswordPolicy (common, or contains the username).</summary>
        WeakPassword,
        /// <summary>Too many failed password attempts for this account right now (AccountGuessThrottle).</summary>
        TooManyAttempts
    }

    public class AuthService(
        AuthDbContext db, IConfiguration config, IHttpClientFactory httpClientFactory, ILogger<AuthService> logger,
        AccountGuessThrottle throttle)
    {
        // A fixed, meaningless stored hash used only to burn the same PBKDF2 cost when a
        // username doesn't exist. The comparison itself is constant-time
        // (CryptographicOperations.FixedTimeEquals), but every call site used to short-circuit
        // past it entirely via "user is null || !VerifyPassword(...)" - skipping ~200k
        // PBKDF2-SHA512 iterations makes a nonexistent-username response measurably faster than a
        // wrong-password one, which is a reliable timing oracle for account enumeration. Always
        // verifying (against this dummy hash when there's no real user) closes that gap; it can
        // never actually match a real password.
        private static readonly string DummyPasswordHash = PasswordHashing.Dummy;

        // The one place a user's password is checked (login, delete, rename, change password): per-
        // account guessing friction first (AccountGuessThrottle, A07 F2), then the constant-cost check.
        // Returns Success with the user, InvalidCredentials, or TooManyAttempts.
        // <paramref name="operation"/> names the caller in the security log (login, delete, rename, change-password).
        private async Task<(AccountUpdateResult Result, User? User)> CheckPasswordAsync(string username, string password,
            string operation)
        {
            using var turn = await throttle.EnterAsync(username);
            if (turn is null)
            {
                SecurityLog.Warn(logger, "auth.credentials.throttled", username, "refused", operation);
                return (AccountUpdateResult.TooManyAttempts, null);
            }

            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == username);
            if (!PasswordHashing.Verify(password, user?.PasswordHash ?? DummyPasswordHash, Pepper, out var needsRehash)
                || user is null)
            {
                throttle.RecordFailure(username);
                // Same event whether or not the account exists - the log must not become an enumeration aid.
                SecurityLog.Warn(logger, "auth.credentials.failed", username, "refused", operation);
                return (AccountUpdateResult.InvalidCredentials, null);
            }

            throttle.RecordSuccess(username);
            // Stored with older parameters (A04 F3): replace it now that we have the password.
            if (needsRehash)
            {
                user.PasswordHash = HashPassword(password);
                await db.SaveChangesAsync();
            }
            return (AccountUpdateResult.Success, user);
        }

        public async Task<AuthResponse?> RegisterAsync(RegisterRequest req)
        {
            // Taken = same NameKey (accents removed, case folded): "Émile" is taken by "emile".
            var key = NameKey.For(req.Username);
            if (await db.Users.AnyAsync(u => u.UsernameKey == key || u.Username == req.Username) ||
                await IsUsernameReservedAsync(req.Username))
            {
                SecurityLog.Info(logger, "auth.register", req.Username, "refused", "name-taken");
                return null;
            }

            var user = new User
            {
                Username = req.Username,
                UsernameKey = key,
                PasswordHash = HashPassword(req.Password)
            };

            db.Users.Add(user);
            try
            {
                await db.SaveChangesAsync();
            }
            catch (DbUpdateException)
            {
                // The same name (key) registered at the same moment - the unique index decided.
                db.ChangeTracker.Clear();
                SecurityLog.Info(logger, "auth.register", req.Username, "refused", "name-taken");
                return null;
            }

            SecurityLog.Info(logger, "auth.register", user.Username, "ok");
            return BuildToken(user);
        }

        // No token is issued while MustChangePassword is set - the token is what grants realm
        // access, so a flagged account has to go through ChangePasswordAsync (or a reset link)
        // first. Only reported after the password verified, so it can't be used to find out
        // which accounts are flagged without knowing their password.
        public async Task<(AccountUpdateResult Result, AuthResponse? Response)> LoginAsync(LoginRequest req)
        {
            var (check, user) = await CheckPasswordAsync(req.Username, req.Password, "login");
            if (user is null)
                return (check, null);

            if (user.MustChangePassword)
            {
                SecurityLog.Info(logger, "auth.login", user.Username, "password-change-required");
                return (AccountUpdateResult.PasswordChangeRequired, null);
            }

            SecurityLog.Info(logger, "auth.login", user.Username, "ok");
            return (AccountUpdateResult.Success, BuildToken(user));
        }

        // GDPR Art. 17 right to erasure. Re-verifies the password (rather than trusting a JWT)
        // so this can be called from a simple, stateless "delete my account" form without this
        // service needing to validate tokens itself. Deletes character data on every configured
        // realm before removing the user row — if any realm can't be reached, nothing is deleted
        // here either, so a retry doesn't leave orphaned characters behind on the realms that did
        // succeed the first time... except those already deleted; that's an accepted trade-off
        // for a best-effort, small-scale deployment rather than a distributed transaction.
        public async Task<AccountUpdateResult> DeleteAccountAsync(LoginRequest req)
        {
            var (check, user) = await CheckPasswordAsync(req.Username, req.Password, "delete");
            if (user is null)
                return check;

            return await DeleteUserAsync(user, "self");
        }

        private async Task<AccountUpdateResult> DeleteUserAsync(User user, string by)
        {
            if (!await CallOnEveryRealmAsync(baseUrl => new HttpRequestMessage(
                    HttpMethod.Delete,
                    $"{baseUrl}/api/admin/characters/{Uri.EscapeDataString(user.Username)}")))
            {
                SecurityLog.Warn(logger, "auth.account.deleted", user.Username, "failed", $"by-{by};realm-unreachable");
                return AccountUpdateResult.RealmUnreachable;
            }

            // Tokens of the deleted account stayed valid for up to Jwt:ExpirationHours, so a still
            // logged-in client could create new characters under the deleted username - which the
            // next registrant of that name would then own.
            await RevokeSessionsOnEveryRealmAsync(user.Username, DateTime.UtcNow);

            db.Users.Remove(user);
            ReserveUsername(user.Username);
            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.account.deleted", user.Username, "ok", $"by-{by}");
            return AccountUpdateResult.Success;
        }

        // ── Released usernames (see Models/ReleasedUsername) ─────────────────────
        // Reserved for as long as a token issued under the old name can still be valid.
        private TimeSpan UsernameReservation =>
            TimeSpan.FromHours(Math.Max(1, config.GetValue("Jwt:ExpirationHours", 24)));

        // Reservations are stored by NameKey, so a freed "Émile" also blocks "emile" for the period.
        private void ReserveUsername(string username)
        {
            var key = NameKey.For(username);
            var existing = db.ReleasedUsernames.Find(key);
            if (existing is not null)
                existing.ReleasedAt = DateTime.UtcNow;
            else
                db.ReleasedUsernames.Add(new ReleasedUsername { Username = key });
        }

        private async Task<bool> IsUsernameReservedAsync(string username)
        {
            var cutoff = DateTime.UtcNow - UsernameReservation;
            var expired = await db.ReleasedUsernames.Where(r => r.ReleasedAt < cutoff).ToListAsync();
            if (expired.Count > 0)
            {
                db.ReleasedUsernames.RemoveRange(expired);
                await db.SaveChangesAsync();
            }
            var key = NameKey.For(username);
            return await db.ReleasedUsernames.AnyAsync(r => r.Username == key || r.Username == username);
        }

        // Username is what Character.UserId is keyed by on every realm (see Character.cs), so
        // renaming an account has to rename the character rows too, not just this row — otherwise
        // every character the user owns silently becomes unreachable under the old username. The
        // caller also needs a freshly-minted token afterwards: the old one's UniqueName claim still
        // carries the old username, which no longer matches anything once the rename lands.
        public async Task<(AccountUpdateResult Result, AuthResponse? Response)> ChangeUsernameAsync(ChangeUsernameRequest req)
        {
            var (check, user) = await CheckPasswordAsync(req.Username, req.Password, "rename");
            if (user is null)
                return (check, null);

            if (req.NewUsername == user.Username)
                return (AccountUpdateResult.Success, BuildToken(user));

            // A change of case or accents only ("benn" -> "Benn", "Emile" -> "Émile") keeps the same
            // NameKey: allowed, frees nothing.
            var newKey = NameKey.For(req.NewUsername);
            var caseOnly = newKey == NameKey.For(user.Username);
            if (!caseOnly && (await db.Users.AnyAsync(u => u.UsernameKey == newKey || u.Username == req.NewUsername) ||
                              await IsUsernameReservedAsync(req.NewUsername)))
                return (AccountUpdateResult.Conflict, null);

            // The auth row is written first, inside a transaction that is only committed once every
            // realm has renamed too. The realms used to be renamed BEFORE this save: if someone
            // registered the same name in between, the unique index failed the save (500) while the
            // characters already sat under that name - i.e. with the other person's new account
            // (security review 2026-11-26, A10 F3). Now the index decides before any realm is touched.
            var oldUsername = user.Username;
            await using var tx = await db.Database.BeginTransactionAsync();
            user.Username = req.NewUsername;
            user.UsernameKey = newKey;
            if (!caseOnly)
                ReserveUsername(oldUsername);
            try
            {
                await db.SaveChangesAsync();
            }
            catch (DbUpdateException)
            {
                await tx.RollbackAsync();
                db.ChangeTracker.Clear();
                return (AccountUpdateResult.Conflict, null);
            }

            var renamed = await RenameOnRealmsAsync(oldUsername, req.NewUsername);
            if (renamed is null)
            {
                await tx.RollbackAsync();
                db.ChangeTracker.Clear();
                SecurityLog.Warn(logger, "auth.account.renamed", oldUsername, "failed", $"to-{req.NewUsername};realm-unreachable");
                return (AccountUpdateResult.RealmUnreachable, null);
            }

            await tx.CommitAsync();
            SecurityLog.Info(logger, "auth.account.renamed", oldUsername, "ok", $"to-{req.NewUsername}");
            return (AccountUpdateResult.Success, BuildToken(user));
        }

        // Renames the characters on every realm. On the first failure the realms already renamed are
        // renamed back (best effort, logged), and null is returned - so a half-renamed account across
        // several realms doesn't stay behind.
        private async Task<List<RealmDefinition>?> RenameOnRealmsAsync(string from, string to)
        {
            var client = httpClientFactory.CreateClient();
            HttpRequestMessage Request(string baseUrl, string oldName, string newName) =>
                new(HttpMethod.Put, $"{baseUrl}/api/admin/characters/rename")
                {
                    Content = JsonContent.Create(new { OldUsername = oldName, NewUsername = newName })
                };

            var done = new List<RealmDefinition>();
            foreach (var realm in ConfiguredRealms)
            {
                if (await SendToRealmAsync(client, realm, baseUrl => Request(baseUrl, from, to)))
                {
                    done.Add(realm);
                    continue;
                }

                foreach (var back in done)
                {
                    if (!await SendToRealmAsync(client, back, baseUrl => Request(baseUrl, to, from)))
                        logger.LogError(
                            "Rename {From} -> {To} failed on realm '{Failed}'; renaming back on realm '{Realm}' failed too - " +
                            "its characters now sit under '{To}' while the account is still '{From}'. Fix by hand.",
                            from, to, realm.Name, back.Name, to, from);
                }
                return null;
            }
            return done;
        }

        public async Task<(AccountUpdateResult Result, AuthResponse? Response)> ChangePasswordAsync(ChangePasswordRequest req)
        {
            var (check, user) = await CheckPasswordAsync(req.Username, req.OldPassword, "change-password");
            if (user is null)
                return (check, null);

            // A forced change is pointless if the "new" password is the one that was just flagged.
            if (user.MustChangePassword && req.NewPassword == req.OldPassword)
                return (AccountUpdateResult.Conflict, null);

            var wasForced = user.MustChangePassword;
            user.PasswordHash = HashPassword(req.NewPassword);
            user.MustChangePassword = false;
            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.password.changed", user.Username, "ok", wasForced ? "forced" : "self");

            // Sessions opened with the old password end; the token returned below is issued after the
            // cut-off, so the caller's own new session keeps working.
            await RevokeSessionsOnEveryRealmAsync(user.Username, DateTime.UtcNow);
            return (AccountUpdateResult.Success, BuildToken(user));
        }

        // ── Password reset (no email service: operator-mediated, see PasswordResetRequest) ──

        // Public entry point. Always looks identical from the outside whether or not the username
        // exists (the controller answers 202 either way) - this only records a Pending request for
        // a real account, at most one at a time so it can't be used to flood the operator's queue.
        // The contact email is only stored on the request (for the operator to reply to), never on
        // the account. A second ask while one is pending does not replace the first email - the
        // operator verifies the person anyway, and it keeps strangers from overwriting it.
        public async Task RequestPasswordResetAsync(string username, string? contactEmail = null)
        {
            await PurgeStaleResetRequestsAsync();

            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == username);
            if (user is null)
            {
                SecurityLog.Info(logger, "auth.reset.requested", username, "no-such-account");
                return;
            }

            var email = string.IsNullOrWhiteSpace(contactEmail) ? null : contactEmail.Trim();
            var pending = await db.PasswordResetRequests.FirstOrDefaultAsync(r =>
                r.UserId == user.Id && r.Status == PasswordResetStatus.Pending);
            if (pending is not null)
            {
                if (pending.ContactEmail is null && email is not null)
                {
                    pending.ContactEmail = email;
                    await db.SaveChangesAsync();
                }
                SecurityLog.Info(logger, "auth.reset.requested", user.Username, "already-pending");
                return;
            }

            db.PasswordResetRequests.Add(new PasswordResetRequest { UserId = user.Id, ContactEmail = email });
            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.reset.requested", user.Username, "recorded");
        }

        // Data minimisation for the contact emails: requests nobody finished within this many days
        // are dismissed and their email deleted (the privacy policy promises this limit).
        public const int OpenResetRequestRetentionDays = 30;

        public async Task PurgeStaleResetRequestsAsync()
        {
            var cutoff = DateTime.UtcNow.AddDays(-OpenResetRequestRetentionDays);
            var stale = await db.PasswordResetRequests
                .Where(r => ((r.Status == PasswordResetStatus.Pending || r.Status == PasswordResetStatus.Issued) &&
                             (r.IssuedAt ?? r.RequestedAt) < cutoff) ||
                            ((r.Status == PasswordResetStatus.Used || r.Status == PasswordResetStatus.Dismissed) &&
                             r.ContactEmail != null))
                .ToListAsync();
            if (stale.Count == 0) return;

            foreach (var r in stale)
            {
                if (r.Status is PasswordResetStatus.Pending or PasswordResetStatus.Issued)
                {
                    r.Status = PasswordResetStatus.Dismissed;
                    r.TokenHash = null;
                }
                r.ContactEmail = null;
            }
            await db.SaveChangesAsync();
        }

        // Operator action: verify the person out of band first, then issue. Returns the one-time
        // link - the token itself is never stored, so this is the only time it can be shown.
        // Re-issuing replaces the previous link, so a user only ever has one live link.
        public async Task<(AccountUpdateResult Result, IssuedResetLink? Link)> IssueResetLinkAsync(
            int requestId, int? validMinutes = null)
        {
            var request = await db.PasswordResetRequests.Include(r => r.User)
                .SingleOrDefaultAsync(r => r.Id == requestId);
            if (request is null || request.Status is PasswordResetStatus.Used or PasswordResetStatus.Dismissed)
                return (AccountUpdateResult.NotFound, null);

            return (AccountUpdateResult.Success, await IssueAsync(request, validMinutes));
        }

        // Operator action without a prior user request (e.g. they contacted you directly).
        public async Task<(AccountUpdateResult Result, IssuedResetLink? Link)> IssueResetLinkForUserAsync(
            string username, int? validMinutes = null)
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == username);
            if (user is null)
                return (AccountUpdateResult.NotFound, null);

            var request = await db.PasswordResetRequests.Include(r => r.User)
                .Where(r => r.UserId == user.Id &&
                            (r.Status == PasswordResetStatus.Pending || r.Status == PasswordResetStatus.Issued))
                .OrderByDescending(r => r.RequestedAt)
                .FirstOrDefaultAsync();

            if (request is null)
            {
                request = new PasswordResetRequest { UserId = user.Id, User = user };
                db.PasswordResetRequests.Add(request);
            }

            return (AccountUpdateResult.Success, await IssueAsync(request, validMinutes));
        }

        private async Task<IssuedResetLink> IssueAsync(PasswordResetRequest request, int? validMinutes)
        {
            var minutes = Math.Clamp(
                validMinutes ?? config.GetValue("PasswordReset:LinkValidMinutes", 60), 5, 24 * 60);

            var token = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(
                RandomNumberGenerator.GetBytes(32));

            // Supersede any other live link for this user: only the newest one may work.
            var others = await db.PasswordResetRequests
                .Where(r => r.UserId == request.UserId && r.Id != request.Id && r.Status == PasswordResetStatus.Issued)
                .ToListAsync();
            foreach (var o in others)
            {
                o.Status = PasswordResetStatus.Dismissed;
                o.TokenHash = null;
                o.ContactEmail = null;
            }

            var now = DateTime.UtcNow;
            request.TokenHash = HashToken(token);
            request.Status = PasswordResetStatus.Issued;
            request.IssuedAt = now;
            request.ExpiresAt = now.AddMinutes(minutes);
            await db.SaveChangesAsync();
            // Never the link or token itself - only that one was issued.
            SecurityLog.Info(logger, "auth.reset.link_issued", request.User.Username, "ok", $"valid-{minutes}min");

            // The token rides in the URL *fragment*: it is never sent to the server in the page
            // request, so it stays out of access logs and Referer headers. The page's script reads
            // it and POSTs it to /api/auth/password-reset/confirm.
            var baseUrl = (config["PasswordReset:PublicBaseUrl"] ?? "http://localhost:5050").TrimEnd('/');
            return new IssuedResetLink(
                request.Id, request.User.Username, $"{baseUrl}/reset-password#token={token}", request.ExpiresAt.Value);
        }

        public async Task<AccountUpdateResult> DismissResetRequestAsync(int requestId)
        {
            var request = await db.PasswordResetRequests.SingleOrDefaultAsync(r => r.Id == requestId);
            if (request is null || request.Status is PasswordResetStatus.Used or PasswordResetStatus.Dismissed)
                return AccountUpdateResult.NotFound;

            request.Status = PasswordResetStatus.Dismissed;
            request.TokenHash = null;
            request.ContactEmail = null;
            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.reset.dismissed", null, "ok", $"request-{requestId}");
            return AccountUpdateResult.Success;
        }

        // Public: the user follows the operator-sent link and picks a new password.
        public async Task<AccountUpdateResult> ConfirmPasswordResetAsync(string token, string newPassword)
        {
            var hash = HashToken(token);
            var now = DateTime.UtcNow;
            var request = await db.PasswordResetRequests.Include(r => r.User)
                .SingleOrDefaultAsync(r => r.TokenHash == hash && r.Status == PasswordResetStatus.Issued);

            if (request is null || request.ExpiresAt is null || request.ExpiresAt <= now)
            {
                SecurityLog.Warn(logger, "auth.reset.token_invalid", request?.User.Username, "refused",
                    request is null ? "unknown-token" : "expired");
                return AccountUpdateResult.InvalidToken;
            }

            // The request DTO already rejected common passwords; the username is only known now.
            // The link stays valid, so the user can simply pick another password.
            if (PasswordPolicy.Problem(newPassword, request.User.Username) is not null)
                return AccountUpdateResult.WeakPassword;

            request.User.PasswordHash = HashPassword(newPassword);
            request.User.MustChangePassword = false;
            request.Status = PasswordResetStatus.Used;
            request.UsedAt = now;
            request.TokenHash = null;
            request.ContactEmail = null;

            var open = await db.PasswordResetRequests
                .Where(r => r.UserId == request.UserId && r.Id != request.Id &&
                            (r.Status == PasswordResetStatus.Pending || r.Status == PasswordResetStatus.Issued))
                .ToListAsync();
            foreach (var o in open)
            {
                o.Status = PasswordResetStatus.Dismissed;
                o.TokenHash = null;
                o.ContactEmail = null;
            }

            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.password.reset", request.User.Username, "ok", "reset-link");
            await RevokeSessionsOnEveryRealmAsync(request.User.Username, now);
            return AccountUpdateResult.Success;
        }

        private static string HashToken(string token) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

        // ── Operator (admin site) queries/actions ────────────────────────────────

        public async Task<(List<AdminUserDto> Users, int Total)> AdminListUsersAsync(string? search, int skip, int take)
        {
            var query = db.Users.AsQueryable();
            if (!string.IsNullOrWhiteSpace(search))
                query = query.Where(u => u.Username.Contains(search.Trim()));

            var total = await query.CountAsync();
            var users = await query.OrderBy(u => u.Username)
                .Skip(Math.Max(skip, 0)).Take(Math.Clamp(take, 1, 200))
                .Select(u => new AdminUserDto(
                    u.Id, u.Username, u.CreatedAt, u.MustChangePassword,
                    db.PasswordResetRequests.Count(r => r.UserId == u.Id &&
                        (r.Status == PasswordResetStatus.Pending || r.Status == PasswordResetStatus.Issued))))
                .ToListAsync();
            return (users, total);
        }

        public async Task<AdminUserDto?> AdminGetUserAsync(string username) =>
            await db.Users.Where(u => u.Username == username)
                .Select(u => new AdminUserDto(
                    u.Id, u.Username, u.CreatedAt, u.MustChangePassword,
                    db.PasswordResetRequests.Count(r => r.UserId == u.Id &&
                        (r.Status == PasswordResetStatus.Pending || r.Status == PasswordResetStatus.Issued))))
                .SingleOrDefaultAsync();

        public async Task<AccountUpdateResult> AdminDeleteAccountAsync(string username)
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == username);
            return user is null ? AccountUpdateResult.NotFound : await DeleteUserAsync(user, "operator");
        }

        public async Task<AccountUpdateResult> AdminSetMustChangePasswordAsync(string username, bool required)
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == username);
            if (user is null)
                return AccountUpdateResult.NotFound;

            user.MustChangePassword = required;
            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.admin.force_change", user.Username, required ? "required" : "cleared");

            // An operator forces a change when the password is suspected known to someone else - so
            // whoever is logged in with it is thrown out too, not just kept from logging in again.
            if (required)
                await RevokeSessionsOnEveryRealmAsync(user.Username, DateTime.UtcNow);
            return AccountUpdateResult.Success;
        }

        public async Task<List<PasswordResetDto>> AdminListResetRequestsAsync(bool openOnly)
        {
            await PurgeStaleResetRequestsAsync();
            var now = DateTime.UtcNow;
            var query = db.PasswordResetRequests.AsQueryable();
            if (openOnly)
                query = query.Where(r => r.Status == PasswordResetStatus.Pending ||
                                         (r.Status == PasswordResetStatus.Issued && r.ExpiresAt > now));

            var rows = await query.OrderByDescending(r => r.RequestedAt).Take(200)
                .Select(r => new { r.Id, r.User.Username, r.RequestedAt, r.Status, r.IssuedAt, r.ExpiresAt, r.UsedAt, r.ContactEmail })
                .ToListAsync();

            return rows.Select(r => new PasswordResetDto(
                r.Id, r.Username, r.RequestedAt,
                r.Status == PasswordResetStatus.Issued && r.ExpiresAt <= now ? "Expired" : r.Status.ToString(),
                r.IssuedAt, r.ExpiresAt, r.UsedAt, r.ContactEmail)).ToList();
        }

        // Operator-only rescue path for someone who's genuinely locked out: there's no email on
        // file to send a reset link to (see AuthDbContext/User.cs — deliberately not collected),
        // and ChangePasswordAsync needs the old password, which is exactly what's missing here.
        // Authenticated by the shared Admin:InternalSecret (same header every realm-to-realm admin
        // call already uses) rather than by the account's own credentials, since this is meant to
        // be called by the operator directly (e.g. via curl) after verifying the request out of
        // band - it's not wired into the game UI at all.
        public async Task<AccountUpdateResult> AdminResetPasswordAsync(string username, string newPassword)
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == username);
            if (user is null)
                return AccountUpdateResult.NotFound;

            // The operator chose (and knows, and sent somewhere) this password - so it is temporary
            // in fact, not just in name: the next login must replace it (security review 2026-11-25,
            // A07 F4). Open reset requests are settled by this, and old sessions end (A07 F1).
            user.PasswordHash = HashPassword(newPassword);
            user.MustChangePassword = true;
            var open = await db.PasswordResetRequests
                .Where(r => r.UserId == user.Id &&
                            (r.Status == PasswordResetStatus.Pending || r.Status == PasswordResetStatus.Issued))
                .ToListAsync();
            foreach (var r in open)
            {
                r.Status = PasswordResetStatus.Dismissed;
                r.TokenHash = null;
                r.ContactEmail = null;
            }
            await db.SaveChangesAsync();
            SecurityLog.Info(logger, "auth.admin.password_set", user.Username, "ok", "temporary");

            await RevokeSessionsOnEveryRealmAsync(user.Username, DateTime.UtcNow);
            return AccountUpdateResult.Success;
        }

        // Calls the given request against every configured realm's internal admin API. Stops (and
        // reports failure) on the first realm that can't be reached or rejects the request, leaving
        // the caller to decide not to touch the Users table — see DeleteAccountAsync's remarks on
        // why that's an accepted trade-off rather than a real distributed transaction.
        // buildRequest gets the realm's admin base URL (InternalUrl if configured, else Url; no
        // trailing slash) - see RealmDefinition.AdminUrl.
        private async Task<bool> CallOnEveryRealmAsync(Func<string, HttpRequestMessage> buildRequest)
        {
            var client = httpClientFactory.CreateClient();
            foreach (var realm in ConfiguredRealms)
            {
                if (!await SendToRealmAsync(client, realm, buildRequest))
                    return false;
            }
            return true;
        }

        private static readonly TimeSpan RealmCallTimeout = TimeSpan.FromSeconds(10);

        private List<RealmDefinition> ConfiguredRealms =>
            config.GetSection("Realms").Get<List<RealmDefinition>>() ?? [];

        // One operator call to one realm; true = the realm answered with a success status.
        private async Task<bool> SendToRealmAsync(HttpClient client, RealmDefinition realm,
            Func<string, HttpRequestMessage> buildRequest)
        {
            var adminUrl = realm.AdminUrl;

            // Plain-HTTP realms are allowed (see Program.cs's startup banner for the
            // operator-facing warning), but every single call still needs to be visible in
            // the logs, not just once at boot — this is the exact moment the internal secret
            // actually goes out over the network in the clear.
            if (RealmDefinition.IsInsecure(adminUrl))
            {
                logger.LogWarning(
                    "Sending Admin:InternalSecret to realm '{RealmName}' ({RealmUrl}) over plain HTTP.",
                    realm.Name, adminUrl);
            }

            var request = buildRequest(adminUrl);
            request.Headers.Add("X-Internal-Secret", InternalSecret);

            try
            {
                // Bounded: a rename holds the auth database's write transaction while the realms are
                // called (A10 F3), so a hanging realm must not block it for HttpClient's default 100 s.
                using var timeout = new CancellationTokenSource(RealmCallTimeout);
                var response = await client.SendAsync(request, timeout.Token);
                return response.IsSuccessStatusCode;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // Ends the account's existing sessions on every realm: tokens issued before validAfter stop
        // working and the live game connection is dropped (security review 2026-11-25, A07 F1).
        // Called after the password changed. Best effort, deliberately: unlike deletion, refusing the
        // password change because a realm is down would only help whoever knows the old password. A
        // realm that missed it is logged loudly; its old tokens still expire after Jwt:ExpirationHours.
        private async Task RevokeSessionsOnEveryRealmAsync(string username, DateTime validAfter)
        {
            var client = httpClientFactory.CreateClient();
            var unixSeconds = new DateTimeOffset(DateTime.SpecifyKind(validAfter, DateTimeKind.Utc)).ToUnixTimeSeconds();
            foreach (var realm in ConfiguredRealms)
            {
                var ok = await SendToRealmAsync(client, realm, baseUrl => new HttpRequestMessage(
                    HttpMethod.Post, $"{baseUrl}/api/admin/accounts/{Uri.EscapeDataString(username)}/revoke-sessions")
                {
                    Content = JsonContent.Create(new { TokensValidAfter = unixSeconds })
                });
                if (!ok)
                    logger.LogWarning(
                        "Could not end the existing sessions of '{Username}' on realm '{RealmName}' after a password " +
                        "change - tokens issued before it stay valid there until they expire.",
                        username, realm.Name);
            }
        }

        private string InternalSecret => config["Admin:InternalSecret"]
            ?? throw new InvalidOperationException("Admin:InternalSecret is not configured.");

        private AuthResponse BuildToken(User user)
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config["Jwt:Key"]!));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var hours = config.GetValue<int>("Jwt:ExpirationHours", 24);
            var now = DateTime.UtcNow;
            var expires = now.AddHours(hours);

            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
                new Claim(JwtRegisteredClaimNames.UniqueName, user.Username),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                // Issued-at: realms compare it with the account's session revocation (A07 F1).
                new Claim(JwtRegisteredClaimNames.Iat,
                    new DateTimeOffset(now).ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64)
            };

            var token = new JwtSecurityToken(
                issuer: config["Jwt:Issuer"],
                audience: config["Jwt:Audience"],
                claims: claims,
                expires: expires,
                signingCredentials: creds);

            return new AuthResponse
            {
                Token = new JwtSecurityTokenHandler().WriteToken(token),
                Username = user.Username,
                ExpiresAt = expires
            };
        }

        private string Pepper => config["Security:Pepper"]
            ?? throw new InvalidOperationException("Security:Pepper is not configured.");

        private string HashPassword(string password) => PasswordHashing.Hash(password, Pepper);
    }
}
