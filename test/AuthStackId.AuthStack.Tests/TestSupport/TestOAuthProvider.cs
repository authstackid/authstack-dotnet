using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Fake OAuth provider for testing. Returns predictable AuthStackUser info without any HTTP calls.</summary>
public class TestOAuthProvider : IAuthStackOAuthProvider
{
    public string Name => "test";

    public string AuthorizationUrlBase { get; set; } = "https://test.provider/authorize";

    public AuthStackUserInfo UserInfo { get; set; } =
        new("test@example.com", "Test User", EmailVerification.VerifiedClaim, "test-subject");

    /// <summary>When set, BuildAuthorizationUrl throws this exception, as an OpenID Connect provider
    /// does when its discovery document can't be fetched.</summary>
    public Exception? AuthorizationUrlException { get; set; }

    /// <summary>When set, ExchangeCodeAsync throws this exception instead of returning UserInfo.</summary>
    public Exception? ExchangeException { get; set; }

    /// <summary>When set, RevokeTokenAsync throws this exception instead of completing successfully.</summary>
    public Exception? RevokeException { get; set; }

    public string? LastCodeChallenge { get; private set; }
    public string? LastCodeVerifier  { get; private set; }
    /// <summary>The redirect URI the last code exchange named, which has to be the one the sign-in
    /// started with.</summary>
    public string? LastRedirectUri   { get; private set; }

    public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null)
    {
        if (AuthorizationUrlException is not null)
            throw AuthorizationUrlException;
        LastCodeChallenge = codeChallenge;
        return $"{AuthorizationUrlBase}?redirect_uri={Uri.EscapeDataString(redirectUri)}&state={Uri.EscapeDataString(state)}";
    }

    public Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null, string? codeVerifier = null)
    {
        LastCodeVerifier = codeVerifier;
        LastRedirectUri = redirectUri;
        if (ExchangeException is not null)
            throw ExchangeException;
        return Task.FromResult(UserInfo);
    }

    public Task RevokeTokenAsync(string refreshToken)
    {
        if (RevokeException is not null)
            throw RevokeException;
        return Task.CompletedTask;
    }
}
