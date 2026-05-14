using System.Collections.Concurrent;
using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage.InMemory;

public class InMemoryIdentityStore : IAuthStackIdentityStore
{
    private readonly ConcurrentDictionary<string, AuthStackIdentity> _byId = new();
    private readonly ConcurrentDictionary<string, AuthStackIdentity> _byEmail = new();

    public Task<AuthStackIdentity?> GetAsync(string userId) =>
        Task.FromResult(_byId.GetValueOrDefault(userId));

    public Task<AuthStackIdentity?> GetByEmailAsync(string email) =>
        Task.FromResult(_byEmail.GetValueOrDefault(email.ToLowerInvariant()));

    public Task SaveAsync(AuthStackIdentity AuthStackIdentity)
    {
        _byId[AuthStackIdentity.UserId] = AuthStackIdentity;
        _byEmail[AuthStackIdentity.Email.ToLowerInvariant()] = AuthStackIdentity;
        return Task.CompletedTask;
    }

    public Task<AuthStackIdentity> CreateAsync(AuthStackIdentity identity)
    {
        var normalizedEmail = identity.Email.ToLowerInvariant();
        if (!_byEmail.TryAdd(normalizedEmail, identity))
            throw new InvalidOperationException($"An identity with email '{normalizedEmail}' already exists.");
        _byId[identity.UserId] = identity;
        return Task.FromResult(identity);
    }
}
