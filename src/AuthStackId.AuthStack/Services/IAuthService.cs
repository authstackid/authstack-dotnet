using System.Security.Claims;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Services;

// Nonce doubles as the JTI: a random value embedded in the JWT that /callback uses as a
// single-use token for replay prevention. CsrfHash is the SHA-256 hex of the per-login
// CSRF cookie — /callback verifies it to bind the state to the originating user agent.
// OidcNonce is a separate random value sent to OIDC providers so the returned id_token
// can be bound to this specific authorization request (OIDC core §3.1.2.1).
// Extension is set only for a sign-in a browser extension started at /oauth/ext-connect.
public record StateTokenPayload(string Provider, ExtensionRequest? Extension, string Nonce, string? CsrfHash, string? OidcNonce);

public interface IAuthService
{
    /// <summary>Creates a short-lived signed JWT encoding the OAuth provider name.
    /// Returns the encoded JWT and the nonce embedded in it (used as the JTI for replay prevention
    /// and as the state store key for PKCE verifier storage).
    /// Pass extension for a sign-in started at /oauth/ext-connect, so /callback sends the result to
    /// the extension rather than the frontend.
    /// Pass csrfHash (SHA-256 hex of the CSRF binding cookie) to bind the JWT to the user agent.
    /// Pass oidcNonce to carry the OIDC nonce for id_token verification at /callback.</summary>
    (string Jwt, string Nonce) CreateStateToken(string provider, ExtensionRequest? extension = null, string? csrfHash = null, string? oidcNonce = null);

    /// <summary>Validates the state JWT and returns the embedded provider and, for an extension
    /// sign-in, the extension's request.
    /// Throws <see cref="InvalidOperationException"/> if the token is invalid or expired.</summary>
    StateTokenPayload ValidateStateToken(string state);

    /// <summary>Issues a short-lived access token JWT for the given user.</summary>
    string IssueAccessToken(AuthStackUser user);

    /// <summary>Validates an access token issued by IssueAccessToken, checking signature, issuer,
    /// audience (when configured), lifetime, the access-token type and the user id claim with this
    /// AuthStack instance's own key — independent of any JWT bearer authentication the app has set
    /// up for its own routes. Used to authenticate the admin API, which an app that signs in some
    /// other way must still be able to reach. AddAuthStackJwtBearer checks the same way.</summary>
    /// <returns>The validated principal, or null if the token is missing, malformed, expired,
    /// improperly signed, not an access token, or names no user.</returns>
    ClaimsPrincipal? ValidateAccessToken(string token);

    /// <summary>Creates a cryptographically random opaque refresh token string.</summary>
    string CreateRefreshToken();
}
