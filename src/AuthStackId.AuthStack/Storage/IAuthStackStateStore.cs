using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Persistence for transient OAuth flow state: the PKCE verifier between the provider
/// redirect and the callback, and the one-time nonce /exchange redeems, for the web flow and the
/// extension flow alike. Every key is one the server made.</summary>
public interface IAuthStackStateStore
{
    /// <param name="codeVerifier">PKCE code_verifier to persist alongside the state token; retrieved at /callback.</param>
    Task CreateAsync(string stateToken, string? codeVerifier = null);
    Task<AuthStackState?> GetAsync(string stateToken);
    /// <summary>Reads a state and deletes it in one atomic step: the call that removes it gets it back,
    /// and every other call for the same token gets null, as does a token that is unknown or past its
    /// expiry. What redeems a one-time nonce at /exchange, so that two requests with the same nonce cannot
    /// both be handed tokens, and what takes a pending registration at /register, so that two
    /// confirmations of it make one sign-in.</summary>
    /// <remarks>
    /// The atomicity has to come from the store. A <see cref="GetAsync"/> followed by a
    /// <see cref="DeleteAsync"/> is not it: two requests can both read the state before either deletes it.
    /// </remarks>
    Task<AuthStackState?> ConsumeAsync(string stateToken);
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
    /// <summary>Atomically marks a state JWT nonce as consumed. Returns true on first use, false if already seen
    /// (indicating a replay attempt). TTL matches the state JWT lifetime (5 minutes).</summary>
    Task<bool> TryMarkStateJtiConsumedAsync(string jti);
}
