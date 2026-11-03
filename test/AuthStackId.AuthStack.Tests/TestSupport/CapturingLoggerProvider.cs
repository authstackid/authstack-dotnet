using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Keeps the log entries the host writes, at any level, so a test can look through all of
/// them for something that must never be there. Pass one to <see cref="TestWebApp.CreateAsync"/>
/// through its <c>logs</c> parameter — without one the test host logs nothing at all.</summary>
/// <param name="categoryPrefix">When set, only loggers whose category starts with it are kept. A
/// test about what AuthStack logs passes "AuthStackId.AuthStack", which leaves out ASP.NET Core's own
/// request logging: that one writes every request's URL, query string included, and whether it runs
/// at all is the host app's logging configuration, not something AuthStack's code decides.</param>
public sealed class CapturingLoggerProvider(string? categoryPrefix = null) : ILoggerProvider
{
    private readonly object _lock = new();
    private readonly List<LogEntry> _entries = [];

    /// <summary>A snapshot, so a test can read it while the host is still running.</summary>
    public IReadOnlyList<LogEntry> Entries
    {
        get { lock (_lock) return [.. _entries]; }
    }

    public ILogger CreateLogger(string categoryName) =>
        categoryPrefix is null || categoryName.StartsWith(categoryPrefix, StringComparison.Ordinal)
            ? new CapturingLogger(this, categoryName)
            : NullLogger.Instance;

    public void Dispose() { }

    private void Add(LogEntry entry)
    {
        lock (_lock) _entries.Add(entry);
    }

    /// <summary>The first entry whose text — message, structured values and exception — contains the
    /// secret, or null. The secret is also looked for in its URL-escaped spelling, because a value
    /// that went through a query string would be logged that way. A short secret, such as a
    /// six-digit email code, only counts when it stands alone: inside the hex of a user id it is
    /// chance, not a leak.</summary>
    public LogEntry? FindLeak(string secret)
    {
        var spellings = new[] { secret, Uri.EscapeDataString(secret) }.Distinct().ToArray();
        if (secret.Length >= 16)
            return Entries.FirstOrDefault(e => spellings.Any(s => e.Text.Contains(s, StringComparison.Ordinal)));

        var standalone = spellings.Select(s => new Regex($"(?<![A-Za-z0-9]){Regex.Escape(s)}(?![A-Za-z0-9])")).ToArray();
        return Entries.FirstOrDefault(e => standalone.Any(r => r.IsMatch(e.Text)));
    }

    /// <summary>One line per entry, for a failure message that shows what was logged.</summary>
    public string Dump() => string.Join(Environment.NewLine, Entries.Select(e => $"[{e.Level}] {e.Category}: {e.Text}"));

    /// <param name="Text">Everything the entry carries, in one string: the rendered message, every
    /// structured value, and the exception with its inner exceptions.</param>
    public sealed record LogEntry(LogLevel Level, string Category, string Message, string Text);

    private sealed class CapturingLogger(CapturingLoggerProvider owner, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var message = formatter(state, exception);
            var values = state is IEnumerable<KeyValuePair<string, object?>> pairs
                ? string.Join(" ", pairs.Select(p => $"{p.Key}={p.Value}"))
                : "";
            owner.Add(new LogEntry(logLevel, category, message, $"{message} {values} {exception}"));
        }
    }
}
