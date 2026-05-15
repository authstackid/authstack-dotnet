using Codesense.AuthStack.Providers;

namespace Codesense.AuthStack.Tests.TestSupport;

/// <summary>Fake OAuth provider for testing. Returns predictable AuthStackIdentity info without any HTTP calls.</summary>
public class TestOAuthProvider : IAuthStackOAuthProvider
{
    public string Name => "test";

    public string AuthorizationUrlBase { get; set; } = "https://test.provider/authorize";

    public AuthStackUserInfo UserInfo { get; set; } = new("test@example.com", "Test AuthStackIdentity");

    /// <summary>When set, ExchangeCodeAsync throws this exception instead of returning UserInfo.</summary>
    public Exception? ExchangeException { get; set; }

    /// <summary>When set, RevokeTokenAsync throws this exception instead of completing successfully.</summary>
    public Exception? RevokeException { get; set; }

    public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null) =>
        $"{AuthorizationUrlBase}?redirect_uri={Uri.EscapeDataString(redirectUri)}&state={Uri.EscapeDataString(state)}";

    public Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null)
    {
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
