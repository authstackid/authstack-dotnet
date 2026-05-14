namespace Codesense.AuthStack.Providers;

public interface IAuthStackOAuthProvider
{
    string Name { get; }
    string BuildAuthorizationUrl(string redirectUri, string state);
    Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri);
    
    /// <summary>Revokes a refresh token with the OAuth provider.
    /// This should invalidate the token on the provider's side.
    /// Implementations should be resilient to failures (e.g., token already revoked).</summary>
    Task RevokeTokenAsync(string refreshToken);
}

public record AuthStackUserInfo(string Email, string DisplayName);
