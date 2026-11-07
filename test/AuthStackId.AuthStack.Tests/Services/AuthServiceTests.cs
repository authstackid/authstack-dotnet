using System.IdentityModel.Tokens.Jwt;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthStackId.AuthStack.Tests.Services;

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
    public void CreateStateToken_ReturnsNonEmptyJwt()
    {
        var (jwt, nonce) = _sut.CreateStateToken("google");
        Assert.NotEmpty(jwt);
        Assert.NotEmpty(nonce);
    }

    [Fact]
    public void CreateStateToken_NonceIsUniquePerCall()
    {
        var (_, nonce1) = _sut.CreateStateToken("google");
        var (_, nonce2) = _sut.CreateStateToken("google");
        Assert.NotEqual(nonce1, nonce2);
    }

    [Fact]
    public void CreateStateToken_NonceRoundTripsViaValidate()
    {
        var (jwt, nonce) = _sut.CreateStateToken("google");
        var payload = _sut.ValidateStateToken(jwt);
        Assert.Equal(nonce, payload.Nonce);
    }

    [Fact]
    public void ValidateStateToken_ValidToken_ReturnsProvider()
    {
        var (jwt, _) = _sut.CreateStateToken("google");
        var payload = _sut.ValidateStateToken(jwt);
        Assert.Equal("google", payload.Provider);
        Assert.Null(payload.Extension);
    }

    [Fact]
    public void ValidateStateToken_WithExtensionRequest_ReturnsIt()
    {
        // The callback sends the result where this says, so it has to come back exactly as signed.
        var request = new ExtensionRequest(new string('c', 43), "https://abcdefghijklmnop.chromiumapp.org/");
        var (jwt, _) = _sut.CreateStateToken("github", request);
        var payload = _sut.ValidateStateToken(jwt);
        Assert.Equal("github", payload.Provider);
        Assert.Equal(request, payload.Extension);
    }

    [Fact]
    public void CreateStateToken_WithOidcNonce_RoundTripsViaValidate()
    {
        var (jwt, _) = _sut.CreateStateToken("microsoft", oidcNonce: "my-oidc-nonce");
        var payload = _sut.ValidateStateToken(jwt);
        // The OIDC nonce must survive the sign-then-validate round-trip so /callback can pass
        // it to ExchangeCodeAsync for id_token nonce claim verification.
        Assert.Equal("my-oidc-nonce", payload.OidcNonce);
    }

    [Fact]
    public void CreateStateToken_WithoutOidcNonce_ReturnsNullOidcNonce()
    {
        var (jwt, _) = _sut.CreateStateToken("google");
        var payload = _sut.ValidateStateToken(jwt);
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
        var (jwt, _) = _sut.CreateStateToken("google");
        var tampered = jwt[..^4] + "XXXX";
        Assert.Throws<InvalidOperationException>(() =>
            _sut.ValidateStateToken(tampered));
    }

    [Fact]
    public void IssueAccessToken_ReturnsNonEmptyToken()
    {
        var user = new AuthStackUser
        {
            UserId = "user-1",
            Email = "test@example.com",
            Name = "Test User"
        };

        var token = _sut.IssueAccessToken(user);
        Assert.NotEmpty(token);
    }

    [Fact]
    public void IssueAccessToken_ContainsExpectedClaims()
    {
        var user = new AuthStackUser
        {
            UserId = "user-1",
            Email = "test@example.com",
            Name = "Test User"
        };

        var token = _sut.IssueAccessToken(user);

        // Decode without validation to inspect claims
        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        Assert.Equal("user-1", jwt.Claims.First(c => c.Type == "sub").Value);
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

        var user = new AuthStackUser
        {
            UserId = "user-1",
            Email = "test@example.com",
            Name = "Test User"
        };

        var token = sut.IssueAccessToken(user);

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

        var user = new AuthStackUser
        {
            UserId = "user-1",
            Email = "test@example.com",
            Name = "Test User"
        };

        var token = sut.IssueAccessToken(user);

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

        var user = new AuthStackUser
        {
            UserId = "user-1",
            Email = "test@example.com",
            Name = "Test User"
        };

        var beforeIssue = DateTimeOffset.UtcNow;
        var token = sut.IssueAccessToken(user);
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

    [Fact]
    public void An_access_token_validates_with_its_user()
    {
        var principal = _sut.ValidateAccessToken(_sut.IssueAccessToken(TestUser()));

        Assert.Equal("user-1", principal?.FindFirst("sub")?.Value);
    }

    [Fact]
    public void An_access_token_carries_the_access_token_type()
    {
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(_sut.IssueAccessToken(TestUser()));

        Assert.Equal("at+jwt", jwt.Header.Typ);
    }

    [Fact]
    public void A_state_token_is_not_accepted_as_an_access_token()
    {
        var (state, _) = _sut.CreateStateToken("google");

        Assert.Null(_sut.ValidateAccessToken(state));
    }

    [Fact]
    public void A_state_token_fails_a_check_made_with_the_jwt_secret()
    {
        // An app's own JWT bearer setup: the same secret and issuer, and no audience by default.
        var (state, _) = _sut.CreateStateToken("google");
        var appParameters = new TokenValidationParameters
        {
            ValidIssuer = TestTokens.Issuer,
            ValidateAudience = false,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(TestTokens.Secret)),
        };

        Assert.ThrowsAny<SecurityTokenException>(() =>
            new JwtSecurityTokenHandler().ValidateToken(state, appParameters, out _));
    }

    [Fact]
    public void An_access_token_is_not_accepted_as_a_state_token()
    {
        var token = _sut.IssueAccessToken(TestUser());

        Assert.Throws<InvalidOperationException>(() => _sut.ValidateStateToken(token));
    }

    [Fact]
    public void A_token_without_the_access_token_type_is_refused()
    {
        var token = TestTokens.SignWithSecret(type: null, new() { ["sub"] = "user-1" });

        Assert.Null(_sut.ValidateAccessToken(token));
    }

    [Fact]
    public void A_token_that_names_no_user_is_refused()
    {
        var token = TestTokens.SignWithSecret("at+jwt", new() { ["email"] = "test@example.com" });

        Assert.Null(_sut.ValidateAccessToken(token));
    }

    private static AuthStackUser TestUser() =>
        new() { UserId = "user-1", Email = "test@example.com", Name = "Test User" };
}
