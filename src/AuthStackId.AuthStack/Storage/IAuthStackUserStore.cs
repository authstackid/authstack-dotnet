using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

public interface IAuthStackUserStore
{
    Task<AuthStackUser?> GetAsync(string userId);
    Task<AuthStackUser?> GetByEmailAsync(string email);
    Task SaveAsync(AuthStackUser user);

    /// <summary>Records a sign-in: writes <see cref="AuthStackUser.LastLoginAt"/> and
    /// <see cref="AuthStackUser.Identities"/> of <paramref name="user"/> to the stored user with the
    /// same id, and nothing else. Does nothing when no such user is stored.</summary>
    /// <remarks>A sign-in reads the user, waits on a provider or a hook, and then records itself.
    /// <see cref="SaveAsync"/> writes the whole record, so it would put back the lock that an admin
    /// set in between, and the person would be signed in and unlocked.</remarks>
    Task RecordSignInAsync(AuthStackUser user);

    /// <summary>Creates a new user. Throws <see cref="InvalidOperationException"/> if a user
    /// with the same email already exists. The caller is responsible for checking existence first
    /// and handling concurrent registration via the state token lifecycle.</summary>
    Task<AuthStackUser> CreateAsync(AuthStackUser user);
}
