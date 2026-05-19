using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

public interface IAuthStackUserStore
{
    Task<AuthStackUser?> GetAsync(string userId);
    Task<AuthStackUser?> GetByEmailAsync(string email);
    Task SaveAsync(AuthStackUser user);

    /// <summary>Creates a new user. Throws <see cref="InvalidOperationException"/> if a user
    /// with the same email already exists. The caller is responsible for checking existence first
    /// and handling concurrent registration via the state token lifecycle.</summary>
    Task<AuthStackUser> CreateAsync(AuthStackUser user);
}
