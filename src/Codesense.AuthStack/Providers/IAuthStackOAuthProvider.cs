namespace Codesense.AuthStack.Providers;

public interface IAuthStackOAuthProvider
{
    string Name { get; }

    // oidcNonce: random value to embed as the OIDC nonce query parameter (OIDC core §3.1.2.1).
    // Non-OIDC providers (GitHub, plain OAuth 2.0) ignore it.
    string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null);

    // oidcNonce: expected value to verify against the nonce claim in the returned id_token.
    // Non-OIDC providers ignore it.
    Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null);

    /// <summary>Revokes a refresh token with the OAuth provider.
    /// This should invalidate the token on the provider's side.
    /// Implementations should be resilient to failures (e.g., token already revoked).</summary>
    Task RevokeTokenAsync(string refreshToken);
}

public record AuthStackUserInfo(string Email, string DisplayName);
