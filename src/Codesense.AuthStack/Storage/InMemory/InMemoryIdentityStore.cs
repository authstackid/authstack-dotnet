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

    public Task<(AuthStackIdentity AuthStackIdentity, bool isNew)> GetOrCreateAsync(string email, Func<AuthStackIdentity> factory)
    {
        var normalizedEmail = email.ToLowerInvariant();
        var isNew = false;
        
        var AuthStackIdentity = _byEmail.AddOrUpdate(
            normalizedEmail,
            _ => {
                var newUser = factory();
                _byId[newUser.UserId] = newUser;
                isNew = true;
                return newUser;
            },
            (_, existing) => existing
        );
        
        return Task.FromResult((AuthStackIdentity, isNew));
    }
}
