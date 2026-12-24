using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A session store that takes its <see cref="StoreLatency"/> to be reached, then does what
/// the store it wraps does. The wrapped store decides the outcome of a race; this decides that one
/// can happen.</summary>
internal sealed class LatentSessionStore(IAuthStackSessionStore inner, StoreLatency latency) : IAuthStackSessionStore
{
    private readonly ConcurrentQueue<string> _created = new();
    private WriteHold? _hold;

    /// <summary>The ids of the sessions made through this store, in the order they were made: what the
    /// app created, as opposed to what a test seeded on the wrapped store directly.</summary>
    public IReadOnlyCollection<string> CreatedSessionIds => _created.ToArray();

    /// <summary>Holds the writes from here on as <see cref="WriteHold"/> says, so a request sent once the
    /// first has landed comes between that write and the next.</summary>
    public WriteHold HoldWritesAfterTheFirst() => _hold = new WriteHold();

    public async Task<AuthStackSession> CreateAsync(string userId, string sessionId, string provider, string loginAt, string? credentialId = null)
    {
        var session = await WriteAsync(() => inner.CreateAsync(userId, sessionId, provider, loginAt, credentialId));
        _created.Enqueue(sessionId);
        return session;
    }

    public async Task<AuthStackSession?> GetAsync(string sessionId)
    {
        await latency.BeforeReadAsync();
        return await inner.GetAsync(sessionId);
    }

    public Task<bool> MarkRotatedAsync(string sessionId, string successorSessionId) =>
        WriteAsync(() => inner.MarkRotatedAsync(sessionId, successorSessionId));

    public Task DeleteAllForUserAsync(string userId) =>
        WriteAsync(() => inner.DeleteAllForUserAsync(userId));

    public Task DeleteAllForCredentialAsync(string userId, string credentialId) =>
        WriteAsync(() => inner.DeleteAllForCredentialAsync(userId, credentialId));

    public Task DeleteAsync(string sessionId) =>
        WriteAsync(() => inner.DeleteAsync(sessionId));

    private Task<T> WriteAsync<T>(Func<Task<T>> write)
    {
        async Task<T> AfterTheLatencyAsync()
        {
            await latency.BeforeWriteAsync();
            return await write();
        }

        return _hold is { } hold ? hold.PassAsync(AfterTheLatencyAsync) : AfterTheLatencyAsync();
    }

    private Task WriteAsync(Func<Task> write) =>
        WriteAsync(async () =>
        {
            await write();
            return true;
        });
}
