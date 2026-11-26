using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Myria.Server.Auth.Services
{
    /// <summary>
    /// Password storage: PBKDF2-HMAC-SHA512 with a random 16-byte salt and the configured pepper.
    /// Stored as <c>pbkdf2-sha512$&lt;iterations&gt;$&lt;salt&gt;$&lt;hash&gt;</c> so the work factor can be raised later:
    /// a hash made with older parameters still verifies and is replaced at the next successful login
    /// (security review 2026-11-26, A04 F3). Hashes from before that change are plain
    /// <c>&lt;salt&gt;:&lt;hash&gt;</c> with 200 000 iterations.
    /// </summary>
    public static class PasswordHashing
    {
        public const string Scheme = "pbkdf2-sha512";
        // OWASP Password Storage Cheat Sheet recommendation for PBKDF2-HMAC-SHA512. Raise it here; existing
        // hashes upgrade themselves on login.
        public const int CurrentIterations = 210_000;
        public const int LegacyIterations = 200_000;
        private const int SaltSize = 16;
        private const int HashSize = 32;

        public static string Hash(string password, string pepper) =>
            Hash(password, pepper, RandomNumberGenerator.GetBytes(SaltSize), CurrentIterations);

        private static string Hash(string password, string pepper, byte[] salt, int iterations)
        {
            var hash = Derive(password, pepper, salt, iterations);
            return string.Join('$', Scheme, iterations.ToString(CultureInfo.InvariantCulture),
                Convert.ToBase64String(salt), Convert.ToBase64String(hash));
        }

        /// <summary>
        /// Constant-time check. <paramref name="needsRehash"/> is true when the password matched but the
        /// stored value uses older parameters - store <see cref="Hash(string,string)"/> of it then.
        /// </summary>
        public static bool Verify(string password, string stored, string pepper, out bool needsRehash)
        {
            needsRehash = false;
            if (!TryParse(stored, out var iterations, out var salt, out var expected))
                return false;

            var actual = Derive(password, pepper, salt, iterations);
            if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                return false;

            needsRehash = iterations != CurrentIterations || !stored.StartsWith(Scheme + "$", StringComparison.Ordinal);
            return true;
        }

        private static bool TryParse(string stored, out int iterations, out byte[] salt, out byte[] hash)
        {
            iterations = 0; salt = []; hash = [];
            try
            {
                var parts = stored.Split('$');
                if (parts.Length == 4 && parts[0] == Scheme &&
                    int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out iterations) &&
                    iterations >= LegacyIterations)
                {
                    salt = Convert.FromBase64String(parts[2]);
                    hash = Convert.FromBase64String(parts[3]);
                    return hash.Length == HashSize;
                }

                var legacy = stored.Split(':');
                if (legacy.Length == 2)
                {
                    iterations = LegacyIterations;
                    salt = Convert.FromBase64String(legacy[0]);
                    hash = Convert.FromBase64String(legacy[1]);
                    return hash.Length == HashSize;
                }
            }
            catch (FormatException)
            {
            }
            return false;
        }

        private static byte[] Derive(string password, string pepper, byte[] salt, int iterations) =>
            Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password + pepper), salt, iterations,
                HashAlgorithmName.SHA512, HashSize);

        /// <summary>A well-formed hash that matches no password - burns the same cost for unknown users.</summary>
        public static readonly string Dummy = string.Join('$', Scheme,
            CurrentIterations.ToString(CultureInfo.InvariantCulture),
            Convert.ToBase64String(new byte[SaltSize]), Convert.ToBase64String(new byte[HashSize]));
    }
}
