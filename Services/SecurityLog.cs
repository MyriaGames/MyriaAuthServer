using System.Text;

namespace Myria.Server.Auth.Services
{
    /// <summary>
    /// Security events in one fixed, parseable shape (security review 2026-11-26, A09 F1):
    /// <c>security &lt;event&gt; user=&lt;name&gt; outcome=&lt;outcome&gt; detail=&lt;text&gt;</c>.
    /// Failures and refusals are Warnings, successful account changes Information. Never pass a
    /// password, token, reset link or secret; no IP addresses either (privacy policy §2.3). The admin
    /// site's dashboard counts these lines from the journal.
    /// </summary>
    public static class SecurityLog
    {
        public const string Template = "security {Event} user={User} outcome={Outcome} detail={Detail}";

        private const char LineSeparator = (char)0x2028;
        private const char ParagraphSeparator = (char)0x2029;

        public static void Warn(ILogger logger, string evt, string? user, string outcome, string? detail = null) =>
            logger.LogWarning(Template, evt, Safe(user), Safe(outcome), Safe(detail));

        public static void Info(ILogger logger, string evt, string? user, string outcome, string? detail = null) =>
            logger.LogInformation(Template, evt, Safe(user), Safe(outcome), Safe(detail));

        /// <summary>One token per field: no control characters or line breaks (a typed username can be
        /// anything - that would forge entries), no whitespace (keeps the fields splittable), at most 64
        /// characters, "-" for empty.</summary>
        public static string Safe(string? value)
        {
            if (string.IsNullOrEmpty(value)) return "-";
            var sb = new StringBuilder(Math.Min(value.Length, 65));
            foreach (var c in value)
            {
                if (sb.Length == 64) { sb.Append('~'); break; }
                var bad = char.IsControl(c) || char.IsWhiteSpace(c) || c == LineSeparator || c == ParagraphSeparator;
                sb.Append(bad ? '_' : c);
            }
            return sb.ToString();
        }
    }
}
