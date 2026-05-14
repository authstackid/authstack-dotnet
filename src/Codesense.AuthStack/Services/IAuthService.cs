using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Services;

// Nonce doubles as the JTI: it's a random value already embedded in the JWT that /callback
// uses as a single-use token to enforce replay prevention without a separate jti claim.
// CsrfHash is the SHA-256 hex of the per-login CSRF cookie value — /callback verifies the
// cookie matches the hash to bind the state to the originating user agent.
public record StateTokenPayload(string Provider, string? ExtState, string Nonce, string? CsrfHash);

public interface IAuthService
{
    /// <summary>Creates a short-lived signed JWT encoding the OAuth provider name.
    /// Optionally embeds an extension state token for the ext-connect flow.
    /// Pass csrfHash (SHA-256 hex of the CSRF binding cookie) to bind the JWT to the user agent.</summary>
    string CreateStateToken(string provider, string? extState = null, string? csrfHash = null);

    /// <summary>Validates the state JWT and returns the embedded provider and optional extState.
    /// Throws <see cref="InvalidOperationException"/> if the token is invalid or expired.</summary>
    StateTokenPayload ValidateStateToken(string state);

    /// <summary>Issues a short-lived access token JWT for the given AuthStackIdentity.</summary>
    string IssueAccessToken(AuthStackIdentity AuthStackIdentity);

    /// <summary>Creates a cryptographically random opaque refresh token string.</summary>
    string CreateRefreshToken();
}
