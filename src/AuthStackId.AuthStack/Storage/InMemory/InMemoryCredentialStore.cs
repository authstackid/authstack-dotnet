using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

internal class InMemoryCredentialStore : IAuthStackCredentialStore
{
    private readonly ConcurrentDictionary<string, PasskeyCredential> _credentials = new();

    public Task CreateAsync(PasskeyCredential credential)
    {
        if (!_credentials.TryAdd(credential.CredentialId, credential))
            throw new InvalidOperationException($"Passkey credential '{credential.CredentialId}' already exists.");
        return Task.CompletedTask;
    }

    public Task<PasskeyCredential?> GetAsync(string credentialId) =>
        Task.FromResult(_credentials.TryGetValue(credentialId, out var credential) ? credential : null);

    public Task<IReadOnlyList<PasskeyCredential>> GetForUserAsync(string userId)
    {
        IReadOnlyList<PasskeyCredential> credentials = _credentials.Values
            .Where(c => c.UserId == userId)
            .OrderBy(c => c.CreatedAt, StringComparer.Ordinal)
            .ToList();
        return Task.FromResult(credentials);
    }

    public Task UpdateSignCountAsync(string credentialId, long signCount, string lastUsedAt)
    {
        if (_credentials.TryGetValue(credentialId, out var credential))
        {
            credential.SignCount = signCount;
            credential.LastUsedAt = lastUsedAt;
        }
        return Task.CompletedTask;
    }

    public Task RenameAsync(string credentialId, string deviceName)
    {
        if (_credentials.TryGetValue(credentialId, out var credential))
            credential.DeviceName = deviceName;
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string credentialId)
    {
        _credentials.TryRemove(credentialId, out _);
        return Task.CompletedTask;
    }
}
