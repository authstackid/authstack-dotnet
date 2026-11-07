using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthStackId.AuthStack.Services;

public class AuthService(IOptions<AuthStackOptions> options) : IAuthService
{
    private readonly AuthStackOptions _options = options.Value;
    // MapInboundClaims off: without it, ValidateToken silently renames well-known claims on the way
    // out (e.g. "email" becomes the long http://schemas.xmlsoap.org/.../emailaddress URI), so a
    // principal built from a validated token wouldn't carry the same claim names IssueAccessToken
    // put in — including for AdminOptions.AllowAccess predicates reading ctx.User.
    private readonly JwtSecurityTokenHandler _handler = new() { MapInboundClaims = false };
    private readonly SymmetricSecurityKey _accessKey = AccessTokenValidation.SigningKey(options.Value);
    // State tokens are signed with a key of their own, derived from JwtSecret. Anyone can get one
    // from /oauth/login without signing in, so one signed with JwtSecret itself would pass any
    // check made with JwtSecret, an app's own JWT bearer setup included, as a signed-in user.
    private readonly SymmetricSecurityKey _stateKey = new(HMACSHA256.HashData(
        Encoding.UTF8.GetBytes(options.Value.JwtSecret), "authstack-state-token"u8));

    public (string Jwt, string Nonce) CreateStateToken(string provider, ExtensionRequest? extension = null, string? csrfHash = null, string? oidcNonce = null)
    {
        // 16 random bytes → 128-bit nonce; serves as both the per-token JTI for replay prevention
        // and as the state store key for PKCE verifier storage.
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var claims = new Dictionary<string, object>
        {
            ["provider"] = provider,
            ["nonce"] = nonce
        };
        // Signed with the rest, so the callback can trust where it sends the result.
        if (extension is not null)
        {
            claims["extChallenge"] = extension.Challenge;
            claims["extRedirectUri"] = extension.RedirectUri;
        }
        // Embed the hash (not the raw token) so a leaked JWT doesn't expose the cookie value.
        if (csrfHash is not null)
            claims["csrfHash"] = csrfHash;
        // OIDC nonce: carried through the state JWT so /callback can verify the id_token nonce claim.
        if (oidcNonce is not null)
            claims["oidcNonce"] = oidcNonce;

        var descriptor = new SecurityTokenDescriptor
        {
            Claims = claims,
            Expires = DateTime.UtcNow.AddMinutes(5),
            Issuer = _options.JwtIssuer,
            SigningCredentials = new SigningCredentials(_stateKey, SecurityAlgorithms.HmacSha256)
        };
        return (_handler.CreateEncodedJwt(descriptor), nonce);
    }

    public StateTokenPayload ValidateStateToken(string state)
    {
        var validationParams = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = _options.JwtIssuer,
            ValidateAudience = false,
            ValidateLifetime = true,
            IssuerSigningKey = _stateKey,
            // Zero skew: any tolerance would extend the effective replay window beyond the 5-min JWT lifetime.
            ClockSkew = TimeSpan.Zero
        };

        try
        {
            var principal = _handler.ValidateToken(state, validationParams, out _);
            var provider = principal.FindFirstValue("provider")
                ?? throw new InvalidOperationException("Missing provider claim in state token.");
            var nonce = principal.FindFirstValue("nonce")
                ?? throw new InvalidOperationException("Missing nonce claim in state token.");
            var extChallenge = principal.FindFirstValue("extChallenge");
            var extRedirectUri = principal.FindFirstValue("extRedirectUri");
            var extension = (extChallenge, extRedirectUri) switch
            {
                (null, null) => null,
                ({ } challenge, { } redirectUri) => new ExtensionRequest(challenge, redirectUri),
                _ => throw new InvalidOperationException("State token carries half of an extension request.")
            };
            var csrfHash = principal.FindFirstValue("csrfHash");
            var oidcNonce = principal.FindFirstValue("oidcNonce");
            return new StateTokenPayload(provider, extension, nonce, csrfHash, oidcNonce);
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            throw new InvalidOperationException("Invalid or expired state token.", ex);
        }
    }

    public string IssueAccessToken(AuthStackUser user)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(
            [
                new Claim(AccessTokenValidation.UserIdClaim, user.UserId),
                new Claim("email", user.Email),
                new Claim("name", user.Name)
            ]),
            TokenType = AccessTokenValidation.TokenType,
            Expires = DateTime.UtcNow.AddMinutes(_options.AccessTokenMinutes),
            Issuer = _options.JwtIssuer,
            Audience = string.IsNullOrEmpty(_options.JwtAudience) ? null : _options.JwtAudience,
            SigningCredentials = new SigningCredentials(_accessKey, SecurityAlgorithms.HmacSha256)
        };
        return _handler.CreateEncodedJwt(descriptor);
    }

    public ClaimsPrincipal? ValidateAccessToken(string token)
    {
        try
        {
            var principal = _handler.ValidateToken(token, AccessTokenValidation.Parameters(_options), out _);
            return AccessTokenValidation.NamesUser(principal) ? principal : null;
        }
        // SecurityTokenException covers expiry, signature and issuer/audience mismatches;
        // ArgumentException covers a string that isn't even a well-formed JWT (e.g. a garbage
        // bearer value) — both mean "not a valid access token", which the caller treats as no token.
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            return null;
        }
    }

    public string CreateRefreshToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }
}
