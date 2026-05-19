using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Persistence for transient OAuth flow state.
/// Used by the web nonce-exchange flow (always required) and the extension polling flow.</summary>
public interface IAuthStackStateStore
{
    /// <param name="codeVerifier">PKCE code_verifier to persist alongside the state token; retrieved at /callback.</param>
    Task CreateAsync(string stateToken, string? codeVerifier = null);
    Task<AuthStackState?> GetAsync(string stateToken);
    /// <summary>Marks a state as pending registration for a new user. Sets Email, Name, and Provider
    /// without setting UserId or RefreshToken — the state remains until /register completes it.</summary>
    Task PendAsync(string stateToken, string email, string? name, string provider);
    /// <param name="sessionId">Opaque session ID to place in the cookie — not the refresh token.</param>
    /// <param name="redirectUrl">Optional URL from the hook result; included in the /exchange response.</param>
    Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null);
    Task DeleteAsync(string stateToken);
    /// <summary>Marks the registration_required state as having had its email+name revealed.
    /// Subsequent /exchange calls for this state should omit PII — the client already received it.</summary>
    Task MarkEmailRevealedAsync(string stateToken);
    /// <summary>Atomically marks a state JWT nonce as consumed. Returns true on first use, false if already seen
    /// (indicating a replay attempt). TTL matches the state JWT lifetime (5 minutes).</summary>
    Task<bool> TryMarkStateJtiConsumedAsync(string jti);
}
