using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Hooks;

/// <summary>Implement this interface in the consuming app to hook into auth lifecycle events.
/// Register via services.AddAuthStack().WithHooks&lt;T&gt;().</summary>
public interface IAuthStackHooks
{
    /// <summary>Called after a person signs in, by any method, just before their session is made.
    /// Return <see cref="AuthStackResult.Redirect"/> to send the user to a path or a URL on your app
    /// (any other destination is dropped), or <see cref="AuthStackResult.Default"/> to use the
    /// component's own redirect attribute. An exception is logged, and the sign-in goes on as if you had
    /// returned <see cref="AuthStackResult.Default"/>.</summary>
    Task<AuthStackResult> OnSignedInAsync(AuthStackUser user, string provider, bool isNew);

    /// <summary>Called when a user logs out and their refresh token is revoked.
    /// Use this to perform additional cleanup such as revoking provider tokens or tracking logout events.</summary>
    Task OnSignedOutAsync(string userId, string provider);

    /// <summary>Called after a user is locked (see <see cref="Services.IAuthStackUserAdmin"/>), once
    /// their sessions have already been deleted. Use this to write your own audit trail — AuthStack
    /// keeps no admin audit log of its own.</summary>
    Task OnUserLockedAsync(string userId, string lockedBy, string? reason);

    /// <summary>Called after a user is unlocked.</summary>
    Task OnUserUnlockedAsync(string userId, string unlockedBy);
}

/// <summary>Default no-op implementation used when the consuming app does not register hooks.</summary>
internal class NullAuthStackHooks : IAuthStackHooks
{
    public Task<AuthStackResult> OnSignedInAsync(AuthStackUser user, string provider, bool isNew)
        => Task.FromResult(AuthStackResult.Default());

    public Task OnSignedOutAsync(string userId, string provider) => Task.CompletedTask;

    public Task OnUserLockedAsync(string userId, string lockedBy, string? reason) => Task.CompletedTask;

    public Task OnUserUnlockedAsync(string userId, string unlockedBy) => Task.CompletedTask;
}
