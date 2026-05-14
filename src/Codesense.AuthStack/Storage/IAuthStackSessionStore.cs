using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage;

public interface IAuthStackSessionStore
{
    Task<AuthStackSession> CreateAsync(string userId, string refreshToken, string provider);
    Task<AuthStackSession?> GetAsync(string refreshToken);
    Task DeleteAsync(string refreshToken);
}
