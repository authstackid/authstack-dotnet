using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Registered passkeys. Durable, like users: registered by the same call as the user store.</summary>
public interface IAuthStackCredentialStore
{
    /// <exception cref="InvalidOperationException">A credential with this ID already exists.</exception>
    Task CreateAsync(PasskeyCredential credential);

    Task<PasskeyCredential?> GetAsync(string credentialId);

    /// <summary>Every passkey the user has registered, oldest first.</summary>
    Task<IReadOnlyList<PasskeyCredential>> GetForUserAsync(string userId);

    /// <summary>Records a sign-in: the authenticator's new counter and when it was used.</summary>
    Task UpdateSignCountAsync(string credentialId, long signCount, string lastUsedAt);
}
