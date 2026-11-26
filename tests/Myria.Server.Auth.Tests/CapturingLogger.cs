using Microsoft.Extensions.Logging;

namespace Myria.Server.Auth.Tests;

/// <summary>Collects formatted log lines (level + message) for assertions.</summary>
internal sealed class CapturingLogger<T> : ILogger<T>
{
    private readonly List<(LogLevel Level, string Message)> _lines;
    public CapturingLogger() : this(new()) { }
    internal CapturingLogger(List<(LogLevel, string)> sink) => _lines = sink;

    public IReadOnlyList<(LogLevel Level, string Message)> Lines => _lines;
    public IEnumerable<string> Security => _lines.Select(l => l.Message).Where(m => m.StartsWith("security "));

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        lock (_lines) _lines.Add((logLevel, formatter(state, exception)));
    }
}

/// <summary>Logger factory whose loggers all write into one shared list.</summary>
internal sealed class CapturingLoggerFactory : ILoggerFactory
{
    public List<(LogLevel Level, string Message)> Lines { get; } = new();
    public ILogger CreateLogger(string categoryName) => new CapturingLogger<object>(Lines);
    public void AddProvider(ILoggerProvider provider) { }
    public void Dispose() { }
}
