using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A session store that takes its <see cref="StoreLatency"/> to be reached, then does what
/// the store it wraps does. The wrapped store decides the outcome of a race; this decides that one
/// can happen.</summary>
internal sealed class LatentSessionStore(IAuthStackSessionStore inner, StoreLatency latency) : IAuthStackSessionStore
{
    public async Task<AuthStackSession> CreateAsync(string userId, string sessionId, string provider, string loginAt, string? credentialId = null)
    {
        await latency.BeforeWriteAsync();
        return await inner.CreateAsync(userId, sessionId, provider, loginAt, credentialId);
    }

    public async Task<AuthStackSession?> GetAsync(string sessionId)
    {
        await latency.BeforeReadAsync();
        return await inner.GetAsync(sessionId);
    }

    public async Task<bool> MarkRotatedAsync(string sessionId, string successorSessionId)
    {
        await latency.BeforeWriteAsync();
        return await inner.MarkRotatedAsync(sessionId, successorSessionId);
    }

    public async Task DeleteAllForUserAsync(string userId)
    {
        await latency.BeforeWriteAsync();
        await inner.DeleteAllForUserAsync(userId);
    }

    public async Task DeleteAllForCredentialAsync(string userId, string credentialId)
    {
        await latency.BeforeWriteAsync();
        await inner.DeleteAllForCredentialAsync(userId, credentialId);
    }

    public async Task DeleteAsync(string sessionId)
    {
        await latency.BeforeWriteAsync();
        await inner.DeleteAsync(sessionId);
    }
}
