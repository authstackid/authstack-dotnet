using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Hooks;

/// <summary>Implement this interface in the consuming app to hook into auth lifecycle events.
/// Register via services.AddAuthStack().WithHooks&lt;T&gt;().</summary>
public interface IAuthStackHooks
{
    /// <summary>Called after an identity successfully signs in via OAuth.
    /// Return <see cref="AuthStackResult.Redirect"/> to send the user to a specific URL,
    /// or <see cref="AuthStackResult.Default"/> to use the component's own redirect attribute.</summary>
    Task<AuthStackResult> OnSignedInAsync(AuthStackIdentity identity, string provider, bool isNew);

    /// <summary>Called when an identity logs out and their refresh token is revoked.
    /// Use this to perform additional cleanup such as revoking provider tokens or tracking logout events.</summary>
    Task OnSignedOutAsync(string userId, string provider);
}

/// <summary>Default no-op implementation used when the consuming app does not register hooks.</summary>
internal class NullAuthStackHooks : IAuthStackHooks
{
    public Task<AuthStackResult> OnSignedInAsync(AuthStackIdentity identity, string provider, bool isNew)
        => Task.FromResult(AuthStackResult.Default());

    public Task OnSignedOutAsync(string userId, string provider) => Task.CompletedTask;
}
