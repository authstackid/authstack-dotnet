using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A state store that takes its <see cref="StoreLatency"/> to be reached, then does what the
/// store it wraps does. See <see cref="LatentSessionStore"/>.</summary>
internal sealed class LatentStateStore(IAuthStackStateStore inner, StoreLatency latency) : IAuthStackStateStore
{
    public async Task CreateAsync(string stateToken, string? codeVerifier = null)
    {
        await latency.BeforeWriteAsync();
        await inner.CreateAsync(stateToken, codeVerifier);
    }

    public async Task<AuthStackState?> GetAsync(string stateToken)
    {
        await latency.BeforeReadAsync();
        return await inner.GetAsync(stateToken);
    }

    public async Task<AuthStackState?> ConsumeAsync(string stateToken)
    {
        await latency.BeforeWriteAsync();
        return await inner.ConsumeAsync(stateToken);
    }

    public async Task PendAsync(string stateToken, string provider, AuthStackUserInfo info)
    {
        await latency.BeforeWriteAsync();
        await inner.PendAsync(stateToken, provider, info);
    }

    public async Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null)
    {
        await latency.BeforeWriteAsync();
        await inner.CompleteAsync(stateToken, userId, sessionId, redirectUrl);
    }

    public async Task DeleteAsync(string stateToken)
    {
        await latency.BeforeWriteAsync();
        await inner.DeleteAsync(stateToken);
    }

    public async Task MarkEmailRevealedAsync(string stateToken)
    {
        await latency.BeforeWriteAsync();
        await inner.MarkEmailRevealedAsync(stateToken);
    }

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        await latency.BeforeWriteAsync();
        return await inner.TryMarkStateJtiConsumedAsync(jti);
    }
}
