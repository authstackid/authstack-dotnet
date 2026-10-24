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

    /// <summary>Sets the label the user gave the passkey. Does nothing if it was removed meanwhile.</summary>
    Task RenameAsync(string credentialId, string deviceName);

    /// <summary>Removes the passkey, so it can no longer sign in. Does nothing if it is already gone.</summary>
    Task DeleteAsync(string credentialId);
}
