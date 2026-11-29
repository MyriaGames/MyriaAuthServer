using Microsoft.AspNetCore.Http;

namespace Myria.Server.Auth.Services
{
    /// <summary>
    /// Refuses game logins from clients older than this server. Clients only update when they
    /// start, so a client left running (or one whose update failed) logged in and played an old
    /// version against newer servers. The required version is the installed release
    /// (.installed_version, written by update-production.sh) or Clients:MinimumVersion; without
    /// either (local/dev runs) nothing is enforced.
    /// Only the game's login is gated: the website's account page uses the same auth API from the
    /// browser. Clients send their version in <see cref="Header"/>; a login without it is refused
    /// unless it comes from a browser (User-Agent "Mozilla/..."; the game's HttpClient sends none),
    /// since clients from before 0.2.32 don't send it. The realm enforces the same rule on every
    /// game endpoint regardless.
    /// Myria World (Mono) has its own version line and its own realm, which gates its clients itself:
    /// a login that says <see cref="ClientHeader"/>: mono is never refused here (MONO-013).
    /// Keep identical in behaviour to Myria.Server.Realm's Services/ClientVersionGate.cs.
    /// </summary>
    public static class ClientVersionGate
    {
        public const string Header = "X-Myria-Client-Version";
        /// <summary>Which game sends the request; "mono" for Myria World, absent for the classic game.</summary>
        public const string ClientHeader = "X-Myria-Client";
        public const string MonoClient = "mono";

        public static Version? Required(string? configured, string? installedMarker) =>
            Parse(configured) ?? Parse(installedMarker);

        public static Version? Parse(string? text)
        {
            if (string.IsNullOrWhiteSpace(text) || !Version.TryParse(text.Trim(), out var v)) return null;
            return new Version(v.Major, v.Minor, Math.Max(0, v.Build));   // compare major.minor.patch only
        }

        public static bool IsOutdated(string? clientVersion, Version required) =>
            Parse(clientVersion) is not { } v || v < required;

        public static bool IsBrowser(string? userAgent) =>
            userAgent is not null && userAgent.StartsWith("Mozilla/", StringComparison.Ordinal);

        /// <summary>Whether this request is a game login that must be refused.</summary>
        public static bool Refuses(string method, PathString path, string? clientVersion, string? userAgent, Version required,
            string? client = null)
        {
            if (!HttpMethods.IsPost(method) || !path.Equals("/api/auth/login", StringComparison.OrdinalIgnoreCase))
                return false;
            if (string.Equals(client?.Trim(), MonoClient, StringComparison.OrdinalIgnoreCase)) return false;   // Mono realm gates itself
            if (clientVersion is null && IsBrowser(userAgent)) return false;   // website account page
            return IsOutdated(clientVersion, required);
        }

        public static string Message(Version required) =>
            $"Your Myria game is out of date - this server needs version {required} or newer. " +
            "Close the game and start it again: it installs the update when it starts.";

        public static void Use(WebApplication app, Version? required)
        {
            if (required is null) return;
            app.Use(async (ctx, next) =>
            {
                if (Refuses(ctx.Request.Method, ctx.Request.Path,
                        ctx.Request.Headers[Header].FirstOrDefault(),
                        ctx.Request.Headers.UserAgent.FirstOrDefault(), required,
                        ctx.Request.Headers[ClientHeader].FirstOrDefault()))
                {
                    ctx.Response.StatusCode = StatusCodes.Status426UpgradeRequired;
                    ctx.Response.ContentType = "text/plain; charset=utf-8";
                    await ctx.Response.WriteAsync(Message(required));
                    return;
                }
                await next();
            });
        }
    }
}
