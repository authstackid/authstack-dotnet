using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Models;
using Codesense.AuthStack.Services;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Tests.Services;

public class AuthServiceTests
{
    private readonly AuthService _sut;

    public AuthServiceTests()
    {
        var options = Options.Create(new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            AccessTokenMinutes = 15
        });
        _sut = new AuthService(options);
    }

    [Fact]
    public void CreateStateToken_ReturnsNonEmptyToken()
    {
        var token = _sut.CreateStateToken("google");
        Assert.NotEmpty(token);
    }

    [Fact]
    public void ValidateStateToken_ValidToken_ReturnsProvider()
    {
        var token = _sut.CreateStateToken("google");
        var payload = _sut.ValidateStateToken(token);
        Assert.Equal("google", payload.Provider);
        Assert.Null(payload.ExtState);
    }

    [Fact]
    public void ValidateStateToken_WithExtState_ReturnsExtState()
    {
        var token = _sut.CreateStateToken("github", extState: "ext-abc123");
        var payload = _sut.ValidateStateToken(token);
        Assert.Equal("github", payload.Provider);
        Assert.Equal("ext-abc123", payload.ExtState);
    }

    [Fact]
    public void CreateStateToken_WithOidcNonce_RoundTripsViaValidate()
    {
        var token = _sut.CreateStateToken("microsoft", oidcNonce: "my-oidc-nonce");
        var payload = _sut.ValidateStateToken(token);
        // The OIDC nonce must survive the sign-then-validate round-trip so /callback can pass
        // it to ExchangeCodeAsync for id_token nonce claim verification.
        Assert.Equal("my-oidc-nonce", payload.OidcNonce);
    }

    [Fact]
    public void CreateStateToken_WithoutOidcNonce_ReturnsNullOidcNonce()
    {
        var token = _sut.CreateStateToken("google");
        var payload = _sut.ValidateStateToken(token);
        Assert.Null(payload.OidcNonce);
    }

    [Fact]
    public void ValidateStateToken_InvalidToken_Throws()
    {
        Assert.Throws<InvalidOperationException>(() =>
            _sut.ValidateStateToken("not.a.valid.token"));
    }

    [Fact]
    public void ValidateStateToken_TamperedToken_Throws()
    {
        var token = _sut.CreateStateToken("google");
        var tampered = token[..^4] + "XXXX";
        Assert.Throws<InvalidOperationException>(() =>
            _sut.ValidateStateToken(tampered));
    }

    [Fact]
    public void IssueAccessToken_ReturnsNonEmptyToken()
    {
        var AuthStackIdentity = new AuthStackIdentity
        {
            UserId = "AuthStackIdentity-1",
            Email = "test@example.com",
            DisplayName = "Test AuthStackIdentity"
        };

        var token = _sut.IssueAccessToken(AuthStackIdentity);
        Assert.NotEmpty(token);
    }

    [Fact]
    public void IssueAccessToken_ContainsExpectedClaims()
    {
        var AuthStackIdentity = new AuthStackIdentity
        {
            UserId = "AuthStackIdentity-1",
            Email = "test@example.com",
            DisplayName = "Test AuthStackIdentity"
        };

        var token = _sut.IssueAccessToken(AuthStackIdentity);

        // Decode without validation to inspect claims
        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        Assert.Equal("AuthStackIdentity-1", jwt.Claims.First(c => c.Type == "sub").Value);
        Assert.Equal("test@example.com", jwt.Claims.First(c => c.Type == "email").Value);
    }

    [Fact]
    public void CreateRefreshToken_ReturnsUniqueTokens()
    {
        var t1 = _sut.CreateRefreshToken();
        var t2 = _sut.CreateRefreshToken();
        Assert.NotEmpty(t1);
        Assert.NotEqual(t1, t2);
    }

    [Fact]
    public void CreateRefreshToken_IsUrlSafe()
    {
        var token = _sut.CreateRefreshToken();
        Assert.DoesNotContain("+", token);
        Assert.DoesNotContain("/", token);
        Assert.DoesNotContain("=", token);
    }

    [Fact]
    public void IssueAccessToken_IncludesAudience()
    {
        var options = Options.Create(new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            JwtAudience = "test-audience",
            AccessTokenMinutes = 15
        });
        var sut = new AuthService(options);

        var AuthStackIdentity = new AuthStackIdentity
        {
            UserId = "AuthStackIdentity-1",
            Email = "test@example.com",
            DisplayName = "Test AuthStackIdentity"
        };

        var token = sut.IssueAccessToken(AuthStackIdentity);

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        Assert.Equal("test-audience", Assert.Single(jwt.Audiences));
    }

    [Fact]
    public void IssueAccessToken_WithoutAudience_OmitsAudienceClaim()
    {
        var options = Options.Create(new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            JwtAudience = "", // Empty
            AccessTokenMinutes = 15
        });
        var sut = new AuthService(options);

        var AuthStackIdentity = new AuthStackIdentity
        {
            UserId = "AuthStackIdentity-1",
            Email = "test@example.com",
            DisplayName = "Test AuthStackIdentity"
        };

        var token = sut.IssueAccessToken(AuthStackIdentity);

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        Assert.Empty(jwt.Audiences);
    }

    [Fact]
    public void IssueAccessToken_HasCorrectExpiryWindow()
    {
        var options = Options.Create(new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            AccessTokenMinutes = 15
        });
        var sut = new AuthService(options);

        var AuthStackIdentity = new AuthStackIdentity
        {
            UserId = "AuthStackIdentity-1",
            Email = "test@example.com",
            DisplayName = "Test AuthStackIdentity"
        };

        var beforeIssue = DateTimeOffset.UtcNow;
        var token = sut.IssueAccessToken(AuthStackIdentity);
        var afterIssue = DateTimeOffset.UtcNow;

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        var iatClaim = jwt.Claims.First(c => c.Type == "iat");
        var expClaim = jwt.Claims.First(c => c.Type == "exp");

        var iat = DateTimeOffset.FromUnixTimeSeconds(long.Parse(iatClaim.Value));
        var exp = DateTimeOffset.FromUnixTimeSeconds(long.Parse(expClaim.Value));

        // iat should be close to before/after issue (within 10 seconds)
        Assert.True(iat >= beforeIssue.AddSeconds(-1) && iat <= afterIssue.AddSeconds(1),
            $"iat {iat} should be near issue time");

        // exp - iat should be 15 minutes (± 10 seconds for clock skew)
        var expirySeconds = exp.ToUnixTimeSeconds() - iat.ToUnixTimeSeconds();
        var expectedSeconds = 15 * 60;
        Assert.True(expirySeconds >= expectedSeconds - 10 && expirySeconds <= expectedSeconds + 10,
            $"Expiry window {expirySeconds}s should be ~900s (15 minutes)");
    }
}
