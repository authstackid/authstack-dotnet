using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage;

public interface IAuthStackSessionStore
{
    /// <param name="sessionId">Opaque ID that goes in the cookie.</param>
    /// <param name="refreshToken">Server-side credential — never exposed to the client.</param>
    Task<AuthStackSession> CreateAsync(string userId, string sessionId, string refreshToken, string provider);
    Task<AuthStackSession?> GetAsync(string sessionId);
    Task DeleteAsync(string sessionId);
}
