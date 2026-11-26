using System.Net;

namespace Myria.Server.Auth.Tests;

/// <summary>
/// Stands in for the realm servers AuthService fans account delete/rename calls out to.
/// Records every outgoing request so tests can assert on the URL, method, body and the
/// X-Internal-Secret header, and lets a test force a failure to exercise the
/// "realm unreachable, so don't touch the Users table" branch.
/// </summary>
internal sealed class FakeRealmHandler : HttpMessageHandler
{
    private readonly List<RecordedRequest> _requests = [];

    public IReadOnlyList<RecordedRequest> Requests => _requests;

    /// <summary>Status code returned for every call. Set to a 4xx/5xx to simulate a rejecting realm.</summary>
    public HttpStatusCode ResponseStatus { get; set; } = HttpStatusCode.NoContent;

    /// <summary>When set, every call throws this instead of responding — simulates an unreachable realm.</summary>
    public Exception? ThrowOnSend { get; set; }

    /// <summary>Hosts that answer 503 - one realm down while the others are fine.</summary>
    public HashSet<string> FailingHosts { get; } = new(StringComparer.OrdinalIgnoreCase);

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // Read the body before the caller disposes the request; JsonContent is a stream that
        // won't survive being read after SendAsync returns.
        var body = request.Content is null
            ? null
            : await request.Content.ReadAsStringAsync(cancellationToken);

        _requests.Add(new RecordedRequest(
            request.Method,
            request.RequestUri!,
            body,
            request.Headers.TryGetValues("X-Internal-Secret", out var secret)
                ? string.Join(",", secret)
                : null));

        if (ThrowOnSend is not null)
            throw ThrowOnSend;

        if (FailingHosts.Contains(request.RequestUri!.Host))
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);

        return new HttpResponseMessage(ResponseStatus);
    }

    internal sealed record RecordedRequest(
        HttpMethod Method,
        Uri Uri,
        string? Body,
        string? InternalSecret);
}

/// <summary>
/// Hands AuthService an HttpClient backed by <see cref="FakeRealmHandler"/>. AuthService only
/// ever calls CreateClient(), so the other IHttpClientFactory surface isn't needed.
/// </summary>
internal sealed class FakeHttpClientFactory(FakeRealmHandler handler) : IHttpClientFactory
{
    public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
}
