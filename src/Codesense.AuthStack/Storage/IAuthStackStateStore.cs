using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage;

/// <summary>Persistence for transient OAuth flow state.
/// Used by the web nonce-exchange flow (always required) and the extension polling flow.</summary>
public interface IAuthStackStateStore
{
    Task CreateAsync(string stateToken);
    Task<AuthStackState?> GetAsync(string stateToken);
    Task CompleteAsync(string stateToken, string userId, string refreshToken);
    Task DeleteAsync(string stateToken);
}
