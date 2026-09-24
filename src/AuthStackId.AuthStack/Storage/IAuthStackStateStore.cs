using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Persistence for transient OAuth flow state.
/// Used by the web nonce-exchange flow (always required) and the extension polling flow.</summary>
public interface IAuthStackStateStore
{
    /// <param name="codeVerifier">PKCE code_verifier to persist alongside the state token; retrieved at /callback.</param>
    Task CreateAsync(string stateToken, string? codeVerifier = null);
    Task<AuthStackState?> GetAsync(string stateToken);
    /// <summary>Marks a state as pending registration for a new user, carrying the verified identity
    /// the provider returned. Sets Email, Name, Provider, Subject and VerifiedBy without setting
    /// UserId or RefreshToken — the state remains until /register completes it.</summary>
    /// <remarks>
    /// Takes the whole <see cref="AuthStackUserInfo"/> rather than its individual fields for two
    /// reasons: a field added to it later cannot be silently dropped on the way to registration,
    /// and <c>provider</c> and <c>Subject</c> are both strings, so as separate parameters they
    /// could be passed in the wrong order and still compile.
    /// </remarks>
    Task PendAsync(string stateToken, string provider, AuthStackUserInfo info);
    /// <param name="sessionId">Opaque session ID to place in the cookie — not the refresh token.</param>
    /// <param name="redirectUrl">Optional URL from the hook result; included in the /exchange response.</param>
    Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null);
    Task DeleteAsync(string stateToken);
    /// <summary>Marks the registration_required state as having had its email+name revealed.
    /// Subsequent /exchange calls for this state should omit PII — the client already received it.</summary>
    Task MarkEmailRevealedAsync(string stateToken);
    /// <summary>Records that the sign-in this state was waiting for failed, so a polling client
    /// learns why instead of waiting out the TTL.</summary>
    /// <remarks>
    /// Used by the extension flow, whose client holds a state token from before the provider
    /// redirect. A state that does not exist is not an error: the web flow reaches the same failure
    /// paths with nothing to mark.
    /// </remarks>
    /// <param name="error">An <see cref="Endpoints.AuthStackErrorCodes"/> value. Safe to return to
    /// the client — never an exception message.</param>
    Task FailAsync(string stateToken, string error);
    /// <summary>Atomically marks a state JWT nonce as consumed. Returns true on first use, false if already seen
    /// (indicating a replay attempt). TTL matches the state JWT lifetime (5 minutes).</summary>
    Task<bool> TryMarkStateJtiConsumedAsync(string jti);
}
