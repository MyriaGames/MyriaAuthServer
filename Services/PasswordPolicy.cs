namespace Myria.Server.Auth.Services
{
    // What a NEW password must satisfy, beyond the length rules on the DTOs (8-128 characters):
    // not one of the ~47 000 most used passwords, and not containing the account's username
    // (security review 2026-11-25, A07 F2). Length over complexity, as current guidance says - no
    // "one digit, one symbol" rules. Applied wherever a password is chosen: register, change
    // password, reset via link. Existing passwords are never re-checked at login.
    public static class PasswordPolicy
    {
        public const string CommonPasswordMessage =
            "This password is too common and easy to guess. Please choose a different one - a few unrelated words work well.";

        public const string ContainsUsernameMessage =
            "The password must not contain your username.";

        private static readonly Lazy<HashSet<string>> Common = new(LoadCommon);

        /// <summary>Null if <paramref name="password"/> is acceptable, otherwise the message to show the user.</summary>
        public static string? Problem(string? password, string? username)
        {
            if (string.IsNullOrEmpty(password))
                return null; // [Required]/[MinLength] report that

            if (!string.IsNullOrWhiteSpace(username) &&
                password.Contains(username.Trim(), StringComparison.OrdinalIgnoreCase))
                return ContainsUsernameMessage;

            return Common.Value.Contains(password.ToLowerInvariant()) ? CommonPasswordMessage : null;
        }

        private static HashSet<string> LoadCommon()
        {
            using var stream = typeof(PasswordPolicy).Assembly
                .GetManifestResourceStream("Myria.Server.Auth.common-passwords.txt")
                ?? throw new InvalidOperationException("Embedded resource common-passwords.txt is missing.");
            using var reader = new StreamReader(stream);

            var set = new HashSet<string>(StringComparer.Ordinal);
            while (reader.ReadLine() is { } line)
            {
                if (line.Length > 0)
                    set.Add(line.ToLowerInvariant());
            }
            return set;
        }
    }
}
