using System.Net;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Myria.Server.Auth.Data;
using Myria.Server.Auth.Services;

var builder = WebApplication.CreateBuilder(args);

// Refuse to run in Production with the dev-only placeholder Jwt:Key or Security:Pepper
// from the committed appsettings.json — that file ships inside the public repo and the
// published server zip, so those values are not secret. Real ones must come from
// environment variables (Jwt__Key, Security__Pepper) or a local, gitignored
// appsettings.Production.json.
if (builder.Environment.IsProduction())
{
    var jwtKey = builder.Configuration["Jwt:Key"];
    var pepper = builder.Configuration["Security:Pepper"];
    if (ProductionSecrets.IsPlaceholder(jwtKey))
        throw new InvalidOperationException(
            "Jwt:Key is still the dev placeholder (or unset) while running in Production. " +
            "Set a real secret via the Jwt__Key environment variable before starting this service.");
    // HMAC-SHA256 (see AuthService.BuildToken) wants a key at least as long as its output (32
    // bytes/256 bits) to actually use its full security margin - a short-but-real key would
    // pass the placeholder check above yet still be brute-forceable.
    if (Encoding.UTF8.GetByteCount(jwtKey) < 32)
        throw new InvalidOperationException(
            "Jwt:Key is shorter than 32 bytes while running in Production. Set a longer secret " +
            "via the Jwt__Key environment variable — this key signs every player's session token.");
    if (ProductionSecrets.IsPlaceholder(pepper))
        throw new InvalidOperationException(
            "Security:Pepper is still the dev placeholder (or unset) while running in Production. " +
            "Set a real secret via the Security__Pepper environment variable before starting this service.");

    var adminSecret = builder.Configuration["Admin:InternalSecret"];
    if (ProductionSecrets.IsPlaceholder(adminSecret))
        throw new InvalidOperationException(
            "Admin:InternalSecret is still the dev placeholder (or unset) while running in Production. " +
            "Set a real secret via the Admin__InternalSecret environment variable before starting this service.");

    // Login/register submit a password — refuse to serve that over plain HTTP. The committed
    // appsettings.json only defines an Http endpoint (fine for local dev on loopback); a real
    // deployment MUST override Kestrel:Endpoints to an Https endpoint with a real certificate
    // via a gitignored appsettings.Production.json (see Setup/README notes on generating one).
    var httpsUrl  = builder.Configuration["Kestrel:Endpoints:Https:Url"];
    var certPath  = builder.Configuration["Kestrel:Endpoints:Https:Certificate:Path"];
    var certPass  = builder.Configuration["Kestrel:Endpoints:Https:Certificate:Password"];
    if (string.IsNullOrWhiteSpace(httpsUrl) || string.IsNullOrWhiteSpace(certPath) || string.IsNullOrWhiteSpace(certPass))
        throw new InvalidOperationException(
            "No Kestrel:Endpoints:Https (with a Certificate:Path/Password) is configured while running " +
            "in Production. This service would otherwise serve login/register — including the password " +
            "— over plain HTTP. Configure a real HTTPS certificate via appsettings.Production.json.");
    if (!File.Exists(Path.IsPathRooted(certPath) ? certPath : Path.Combine(AppContext.BaseDirectory, certPath)))
        throw new InvalidOperationException($"Kestrel:Endpoints:Https:Certificate:Path '{certPath}' does not exist.");

    // Not fatal (password reset is optional), but a wrong base URL means every reset link the
    // operator sends points somewhere users can't reach - so say so loudly at startup.
    var resetBase = builder.Configuration["PasswordReset:PublicBaseUrl"];
    if (string.IsNullOrWhiteSpace(resetBase) || !resetBase.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        Console.WriteLine(
            "WARNING: PasswordReset:PublicBaseUrl is not an https:// URL. Password-reset links shown in the " +
            "admin site are built from it and are sent to users - set your real public https address.");
}
// Note: the dev-only Kestrel:Endpoints:Http entry deliberately lives in appsettings.Development.json,
// not here - configuration providers merge by key, so if it lived in this file (loaded in every
// environment) it would stay bound alongside the Https endpoint above even in Production. Verified
// empirically: with it in the shared file, Production served plain HTTP on top of HTTPS despite
// the check above. Keeping it Development-only is what makes "Production requires HTTPS" actually
// mean HTTPS-only.

// Database — local SQLite file, no external server/connection required. The connection
// string's "Data Source" is resolved against AppContext.BaseDirectory so it doesn't
// depend on the process's current working directory at launch.
var sqliteConnStr = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder(
    builder.Configuration.GetConnectionString("DefaultConnection"));
if (!Path.IsPathRooted(sqliteConnStr.DataSource))
    sqliteConnStr.DataSource = Path.Combine(AppContext.BaseDirectory, sqliteConnStr.DataSource);
Directory.CreateDirectory(Path.GetDirectoryName(sqliteConnStr.DataSource)!);

builder.Services.AddDbContext<AuthDbContext>(opt => opt.UseSqlite(sqliteConnStr.ConnectionString));

builder.Services.AddScoped<AuthService>();
// Per-account guessing friction (A07 F2) - complements the per-IP "auth" rate limit below.
builder.Services.AddSingleton(new AccountGuessThrottle());
builder.Services.AddHttpClient();

// Basic brute-force / credential-stuffing friction on register+login: 5 attempts per
// minute per client IP, queueing none (extra requests get an immediate 429). This is a
// coarse first line of defense, not a substitute for proper account lockout — it just
// stops naive automated hammering of the auth endpoints.
//
// Reverse proxies: this keys off ctx.Connection.RemoteIpAddress. Behind a reverse proxy on the
// same host (e.g. Caddy serving this service under https://<host>/auth), the TCP peer is always
// 127.0.0.1 - which would collapse this 5/min-per-IP limit into one budget for the whole
// userbase AND make every client pass the admin endpoints' loopback-only check. The
// ForwardedHeaders middleware registered below prevents that: X-Forwarded-For is honored ONLY
// when the TCP peer is loopback (ForwardedHeadersOptions' built-in default) or an IP listed
// under ForwardedHeaders:TrustedProxies, so RemoteIpAddress becomes the real visitor's IP for
// proxied requests. A client connecting directly can't spoof it - its header is ignored because
// it isn't a trusted proxy. The proxy itself must overwrite (not append to) any X-Forwarded-For
// the client sent; Caddy does this by default for clients that aren't its trusted_proxies.
// Same setup as Myria.Server.Realm's Program.cs.
builder.Services.AddRateLimiter(opt =>
{
    opt.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // A hammering client used to be throttled without a trace (security review 2026-11-26, A09 F1).
    // No IP address in the line (privacy policy §2.3) - only that it happened, and where.
    opt.OnRejected = (ctx, _) =>
    {
        var log = ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Myria.Server.Auth.Security");
        SecurityLog.Warn(log, "auth.ratelimit.rejected", null, "refused",
            $"{ctx.HttpContext.Request.Method}:{ctx.HttpContext.Request.Path}");
        return ValueTask.CompletedTask;
    };
    opt.AddPolicy("auth", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 5,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
});

// Loopback is trusted by default (ForwardedHeadersOptions' built-in KnownNetworks/KnownProxies),
// which covers a reverse proxy on the same host. For a proxy on a different host, add its IP
// under ForwardedHeaders:TrustedProxies - otherwise its X-Forwarded-For header is ignored.
var forwardedHeadersOptions = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor
};
foreach (var proxy in builder.Configuration.GetSection("ForwardedHeaders:TrustedProxies").Get<string[]>() ?? [])
{
    if (IPAddress.TryParse(proxy, out var proxyIp))
        forwardedHeadersOptions.KnownProxies.Add(proxyIp);
}

// No AddAuthentication/AddJwtBearer here — this service only issues tokens (register/login
// are anonymous endpoints). JWT validation happens on each realm MyriaServer instance, which
// trusts tokens minted here via the shared Jwt:Key/Issuer/Audience config (see appsettings.json
// _JwtSyncNote) — no live call back to this service is needed for validation.

builder.Services.AddControllers().AddJsonOptions(opt =>
    opt.JsonSerializerOptions.PropertyNameCaseInsensitive = true);

var app = builder.Build();

// Startup version banner — reads the .installed_version marker update-production.sh writes
// (into ./auth/ specifically for this service, since it runs from its own AppContext.BaseDirectory)
// after a deploy. Falls back to a clear "dev" label for local runs / manual deployments.
var versionMarkerPath = Path.Combine(AppContext.BaseDirectory, ".installed_version");
var runningVersion = File.Exists(versionMarkerPath)
    ? File.ReadAllText(versionMarkerPath).Trim()
    : "dev (no .installed_version marker — not deployed via update-production.sh)";
app.Logger.LogInformation("Myria.Server.Auth starting — version: {Version}", runningVersion);

// Plain HTTP is fine behind a reverse proxy on this machine - but then it belongs on loopback, not
// on every interface where only the firewall stands in front of it (security review 2026-11-26, A02 F2).
if (app.Environment.IsProduction())
    foreach (var url in PlainHttpEndpoints.ReachableFromNetwork(builder.Configuration))
        app.Logger.LogWarning(
            "PLAIN HTTP ON THE NETWORK: endpoint {Url} is unencrypted and not bound to loopback. If a reverse " +
            "proxy on this machine terminates TLS, bind it to 127.0.0.1 instead; otherwise passwords and " +
            "session tokens can cross the network in clear text.", url);

// Plain-HTTP realms are allowed (some operators can't put every realm behind HTTPS
// immediately), but every account-delete/rename admin call to one sends Admin:InternalSecret
// in the clear over the network - anyone who can observe that traffic gets the shared secret
// that authenticates realm-to-realm admin calls. Loopback realms are exempt (that traffic
// never leaves the machine). This has to be impossible to miss, so it's both a structured
// LogWarning (for log aggregators/alerting) and a loud console banner (for anyone watching the
// terminal at startup) - deliberately not a hard failure like the Jwt/Admin/HTTPS checks above.
var configuredRealms = builder.Configuration.GetSection("Realms")
    .Get<List<Myria.Server.Auth.Models.RealmDefinition>>() ?? [];
// The admin calls go to AdminUrl (InternalUrl if set), so that's the address that matters here.
var insecureRealms = configuredRealms
    .Where(r => Myria.Server.Auth.Models.RealmDefinition.IsInsecure(r.AdminUrl))
    .ToList();

if (insecureRealms.Count > 0)
{
    foreach (var r in insecureRealms)
        app.Logger.LogWarning(
            "INSECURE REALM CONFIG: realm '{RealmName}' ({RealmUrl}) is plain HTTP, not HTTPS. " +
            "Admin:InternalSecret is sent in the clear on every admin call to this realm.",
            r.Name, r.AdminUrl);

    var prevColor = Console.ForegroundColor;
    Console.ForegroundColor = ConsoleColor.Red;
    Console.WriteLine();
    Console.WriteLine("################################################################");
    Console.WriteLine("!!  WARNING: INSECURE REALM CONFIGURATION (plain HTTP)");
    Console.WriteLine("################################################################");
    foreach (var r in insecureRealms)
        Console.WriteLine($"!!  Realm '{r.Name}' ({r.AdminUrl}) is NOT behind HTTPS.");
    Console.WriteLine("!!  Every admin call (account delete/rename) to a realm above sends");
    Console.WriteLine("!!  Admin:InternalSecret in the clear over the network. This is only");
    Console.WriteLine("!!  acceptable if that realm is unreachable from outside a trusted");
    Console.WriteLine("!!  network (e.g. same machine or a private LAN) — it is NOT safe for");
    Console.WriteLine("!!  a realm reachable over the public internet.");
    Console.WriteLine("!!  Configure Kestrel:Endpoints:Https on that realm as soon as possible.");
    Console.WriteLine("################################################################");
    Console.WriteLine();
    Console.ForegroundColor = prevColor;
}

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
    db.Database.Migrate();

    // Accounts from before UsernameKey existed get theirs now (NameKey can't be computed in SQL).
    var unkeyed = db.Users.Where(u => u.UsernameKey == null).ToList();
    foreach (var u in unkeyed) u.UsernameKey = Myria.Server.Auth.Services.NameKey.For(u.Username);
    if (unkeyed.Count > 0) db.SaveChanges();
}

// No app.UseHttpsRedirection() here: Production is now HTTPS-only at the Kestrel level (see
// the guard above) — there's no plain-HTTP endpoint left to redirect away from. Development
// keeps its plain Http endpoint from appsettings.json for local-loopback convenience.
// Must run before UseRateLimiter and the controllers' loopback checks, which all read
// Connection.RemoteIpAddress - see the reverse-proxy note above the rate limiter.
app.UseForwardedHeaders(forwardedHeadersOptions);
// Outdated game clients are refused (see ClientVersionGate) - before rate limiting/auth, so they
// get the readable "please update" answer rather than some later error.
Myria.Server.Auth.Services.ClientVersionGate.Use(app, Myria.Server.Auth.Services.ClientVersionGate.Required(
    app.Configuration["Clients:MinimumVersion"],
    File.Exists(versionMarkerPath) ? File.ReadAllText(versionMarkerPath) : null));
app.UseRateLimiter();
app.MapControllers();

app.Run();
