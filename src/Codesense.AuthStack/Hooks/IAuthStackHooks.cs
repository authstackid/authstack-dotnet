using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Hooks;

/// <summary>Implement this interface in the consuming app to hook into auth lifecycle events.
/// Register via services.AddCodesenseAuthKit().WithHooks&lt;T&gt;().</summary>
public interface IAuthStackHooks
{
    /// <summary>Called after a AuthStackIdentity successfully signs in via OAuth.
    /// Use this to create app-specific records (e.g. account, subscription) on first sign-in.</summary>
    Task OnSignedInAsync(AuthStackIdentity AuthStackIdentity, bool isNew);

    /// <summary>Called when a AuthStackIdentity logs out and their refresh token is revoked.
    /// Use this to perform additional cleanup, such as revoking provider tokens,
    /// invalidating sessions, or tracking logout events.</summary>
    Task OnSignedOutAsync(string userId, string provider);
}

/// <summary>Default no-op implementation used when the consuming app does not register hooks.</summary>
internal class NullAuthStackHooks : IAuthStackHooks
{
    public Task OnSignedInAsync(AuthStackIdentity AuthStackIdentity, bool isNew) => Task.CompletedTask;
    public Task OnSignedOutAsync(string userId, string provider) => Task.CompletedTask;
}
