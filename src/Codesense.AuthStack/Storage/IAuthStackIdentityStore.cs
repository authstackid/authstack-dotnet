using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage;

public interface IAuthStackIdentityStore
{
    Task<AuthStackIdentity?> GetAsync(string userId);
    Task<AuthStackIdentity?> GetByEmailAsync(string email);
    Task SaveAsync(AuthStackIdentity AuthStackIdentity);
    
    /// <summary>
    /// Atomically retrieves a AuthStackIdentity by email or creates one if it doesn't exist.
    /// Prevents TOCTOU (time-of-check-time-of-use) race conditions during concurrent sign-ups.
    /// </summary>
    Task<(AuthStackIdentity AuthStackIdentity, bool isNew)> GetOrCreateAsync(string email, Func<AuthStackIdentity> factory);
}
