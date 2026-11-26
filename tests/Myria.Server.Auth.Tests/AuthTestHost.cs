using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Myria.Server.Auth.Data;
using Myria.Server.Auth.Services;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// One disposable AuthService wired to a private in-memory database, so each test gets a
/// clean account table without touching the real auth.db on disk.
///
/// SQLite (not EF's InMemory provider) on purpose: the production code relies on relational
/// behaviour the InMemory provider fakes or ignores — most importantly the unique index on
/// Username from <see cref="AuthDbContext.OnModelCreating"/>, which is what makes a duplicate
/// registration fail at all. Testing against InMemory would let bugs in that constraint
/// through. The connection is held open for the fixture's lifetime because a
/// "DataSource=:memory:" database is destroyed the moment its last connection closes.
/// </summary>
internal sealed class AuthTestHost : IDisposable
{
    private readonly SqliteConnection _connection;

    public AuthDbContext Db { get; }
    public AuthService Service { get; }
    public CapturingLogger<AuthService> Log { get; } = new();
    public FakeRealmHandler Realms { get; }

    /// <summary>Real throttle logic, but its 5-second pauses are skipped so tests stay fast.</summary>
    public AccountGuessThrottle Throttle { get; }

    /// <summary>For throttle tests that need control over the pause.</summary>
    public AuthTestHost(AccountGuessThrottle throttle) : this([], [], throttle) { }

    /// <param name="realmUrls">
    /// Realm URLs to publish under the "Realms" config section. Empty by default so tests that
    /// don't care about cross-realm fan-out aren't forced to stub HTTP responses.
    /// </param>
    public AuthTestHost(params string[] realmUrls) : this(realmUrls, []) { }

    /// <param name="internalUrls">Optional per-realm InternalUrl (same index as realmUrls; null = none).</param>
    public AuthTestHost(string[] realmUrls, string?[] internalUrls) : this(realmUrls, internalUrls, null) { }

    private AuthTestHost(string[] realmUrls, string?[] internalUrls, AccountGuessThrottle? throttle)
    {
        Throttle = throttle ?? new AccountGuessThrottle(TimeProvider.System, _ => Task.CompletedTask);

        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();

        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseSqlite(_connection)
            .Options;

        Db = new AuthDbContext(options);
        Db.Database.EnsureCreated();

        Realms = new FakeRealmHandler();

        Service = new AuthService(
            Db,
            BuildConfig(realmUrls, internalUrls),
            new FakeHttpClientFactory(Realms),
            Log,
            Throttle);
    }

    /// <summary>
    /// The minimum config AuthService needs. Values are fixed test constants, never read from
    /// appsettings.json — a test must not start failing because someone edits real config.
    /// The Jwt key is padded past 32 bytes because HMAC-SHA256 signing rejects shorter keys.
    /// </summary>
    public static IConfiguration BuildConfig(params string[] realmUrls) => BuildConfig(realmUrls, []);

    public static IConfiguration BuildConfig(string[] realmUrls, string?[] internalUrls)
    {
        var values = new Dictionary<string, string?>
        {
            ["Jwt:Key"] = "test-signing-key-that-is-long-enough-for-hmac-sha256",
            ["Jwt:Issuer"] = "myria-tests",
            ["Jwt:Audience"] = "myria-tests",
            ["Jwt:ExpirationHours"] = "24",
            ["Security:Pepper"] = "test-pepper",
            ["Admin:InternalSecret"] = TestInternalSecret
        };

        // RealmDefinition is a positional record — the binder builds it through its constructor,
        // so every parameter (Id included) must be present or the whole entry binds to nothing
        // and the Realms list silently comes back empty.
        for (int i = 0; i < realmUrls.Length; i++)
        {
            values[$"Realms:{i}:Id"] = $"realm{i}";
            values[$"Realms:{i}:Name"] = $"Realm{i}";
            values[$"Realms:{i}:Url"] = realmUrls[i];
            if (i < internalUrls.Length && internalUrls[i] is { } internalUrl)
                values[$"Realms:{i}:InternalUrl"] = internalUrl;
        }

        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }

    public const string TestInternalSecret = "test-internal-secret";

    /// <summary>Registers an account directly, for tests whose subject is a later operation.</summary>
    public async Task SeedUserAsync(string username, string password)
    {
        var result = await Service.RegisterAsync(new Models.Dto.RegisterRequest
        {
            Username = username,
            Password = password
        });

        if (result is null)
            throw new InvalidOperationException($"Seeding user '{username}' failed — already registered?");
    }

    /// <summary>Login reduced to "token or null" - most tests only care whether a login succeeds.</summary>
    public async Task<Models.Dto.AuthResponse?> LoginAsync(Models.Dto.LoginRequest req) =>
        (await Service.LoginAsync(req)).Response;

    public void Dispose()
    {
        Db.Dispose();
        _connection.Dispose();
    }
}
