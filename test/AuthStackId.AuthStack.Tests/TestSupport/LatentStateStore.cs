using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A state store that takes its <see cref="StoreLatency"/> to be reached, then does what the
/// store it wraps does. See <see cref="LatentSessionStore"/>.</summary>
internal sealed class LatentStateStore(IAuthStackStateStore inner, StoreLatency latency) : IAuthStackStateStore
{
    public async Task SaveCodeVerifierAsync(string stateId, string codeVerifier)
    {
        await latency.BeforeWriteAsync();
        await inner.SaveCodeVerifierAsync(stateId, codeVerifier);
    }

    public async Task<string?> TakeCodeVerifierAsync(string stateId)
    {
        await latency.BeforeWriteAsync();
        return await inner.TakeCodeVerifierAsync(stateId);
    }

    public async Task SaveSamlRequestAsync(string requestId, PendingSamlRequest request)
    {
        await latency.BeforeWriteAsync();
        await inner.SaveSamlRequestAsync(requestId, request);
    }

    public async Task<PendingSamlRequest?> TakeSamlRequestAsync(string requestId)
    {
        await latency.BeforeWriteAsync();
        return await inner.TakeSamlRequestAsync(requestId);
    }

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        await latency.BeforeWriteAsync();
        return await inner.TryMarkStateJtiConsumedAsync(jti);
    }

    public async Task SaveSignInAsync(string key, CompletedSignIn signIn)
    {
        await latency.BeforeWriteAsync();
        await inner.SaveSignInAsync(key, signIn);
    }

    public async Task<CompletedSignIn?> TakeSignInAsync(string key)
    {
        await latency.BeforeWriteAsync();
        return await inner.TakeSignInAsync(key);
    }

    public async Task SaveExtensionSignInAsync(string key, CompletedSignIn signIn)
    {
        await latency.BeforeWriteAsync();
        await inner.SaveExtensionSignInAsync(key, signIn);
    }

    public async Task<CompletedSignIn?> TakeExtensionSignInAsync(string key)
    {
        await latency.BeforeWriteAsync();
        return await inner.TakeExtensionSignInAsync(key);
    }

    public async Task SaveRegistrationAsync(string key, PendingRegistration registration)
    {
        await latency.BeforeWriteAsync();
        await inner.SaveRegistrationAsync(key, registration);
    }

    public async Task<PendingRegistration?> GetRegistrationAsync(string key)
    {
        await latency.BeforeReadAsync();
        return await inner.GetRegistrationAsync(key);
    }

    public async Task MarkEmailRevealedAsync(string key)
    {
        await latency.BeforeWriteAsync();
        await inner.MarkEmailRevealedAsync(key);
    }

    public async Task<PendingRegistration?> TakeRegistrationAsync(string key)
    {
        await latency.BeforeWriteAsync();
        return await inner.TakeRegistrationAsync(key);
    }
}
