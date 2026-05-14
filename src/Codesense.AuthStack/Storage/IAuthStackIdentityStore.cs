using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage;

public interface IAuthStackIdentityStore
{
    Task<AuthStackIdentity?> GetAsync(string userId);
    Task<AuthStackIdentity?> GetByEmailAsync(string email);
    Task SaveAsync(AuthStackIdentity AuthStackIdentity);

    /// <summary>Creates a new identity. Throws <see cref="InvalidOperationException"/> if an identity
    /// with the same email already exists. The caller is responsible for checking existence first
    /// and handling concurrent registration via the state token lifecycle.</summary>
    Task<AuthStackIdentity> CreateAsync(AuthStackIdentity identity);
}
