namespace Myria.Server.Auth.Models
{
    // Url: the address game clients are told (public, e.g. https://<host>/luria).
    // InternalUrl (optional): where THIS server and the admin site reach the realm's operator API,
    // e.g. http://127.0.0.1:5443 when the realm runs on the same machine. Realms only accept operator
    // calls from their own machine (security review 2026-11-25, A01 F4), and on a home server the
    // public URL may not even be reachable from the server itself (hairpin NAT, A01 F2). Never
    // published to clients.
    // Client (optional, v0.3): which game client lists this realm - "classic" (WPF/Console, the
    // default when omitted) or "mono". Only filters the public directory; operator calls (bans,
    // renames, session revocation) still go to every configured realm.
    public record RealmDefinition(string Id, string Name, string Url, string? InternalUrl = null, string? Client = null)
    {
        public const string ClassicClient = "classic";
        public const string MonoClient    = "mono";

        /// <summary>Whether <paramref name="client"/> lists this realm; a realm without Client is classic.</summary>
        public bool IsListedFor(string client) =>
            string.Equals(string.IsNullOrWhiteSpace(Client) ? ClassicClient : Client.Trim(), client, StringComparison.OrdinalIgnoreCase);

        public string AdminUrl => (string.IsNullOrWhiteSpace(InternalUrl) ? Url : InternalUrl).TrimEnd('/');

        /// <summary>Plain http to a host other than loopback: the admin secret would cross a network unencrypted.</summary>
        public static bool IsInsecure(string url) =>
            Uri.TryCreate(url, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttp
            && uri.Host is not ("localhost" or "127.0.0.1" or "::1" or "[::1]");
    }
}
