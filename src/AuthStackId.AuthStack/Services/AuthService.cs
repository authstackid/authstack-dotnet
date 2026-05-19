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
    private readonly JwtSecurityTokenHandler _handler = new();
    private readonly SymmetricSecurityKey _key =
        new(Encoding.UTF8.GetBytes(options.Value.JwtSecret));

    public (string Jwt, string Nonce) CreateStateToken(string provider, string? extState = null, string? csrfHash = null, string? oidcNonce = null)
    {
        // 16 random bytes → 128-bit nonce; serves as both the per-token JTI for replay prevention
        // and as the state store key for PKCE verifier storage at /login time.
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var claims = new Dictionary<string, object>
        {
            ["provider"] = provider,
            ["nonce"] = nonce
        };
        if (extState is not null)
            claims["extState"] = extState;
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
            SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.HmacSha256)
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
            IssuerSigningKey = _key,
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
            var extState = principal.FindFirstValue("extState");
            var csrfHash = principal.FindFirstValue("csrfHash");
            var oidcNonce = principal.FindFirstValue("oidcNonce");
            return new StateTokenPayload(provider, extState, nonce, csrfHash, oidcNonce);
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
                new Claim("sub", user.UserId),
                new Claim("email", user.Email),
                new Claim("name", user.Name)
            ]),
            Expires = DateTime.UtcNow.AddMinutes(_options.AccessTokenMinutes),
            Issuer = _options.JwtIssuer,
            Audience = string.IsNullOrEmpty(_options.JwtAudience) ? null : _options.JwtAudience,
            SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.HmacSha256)
        };
        return _handler.CreateEncodedJwt(descriptor);
    }

    public string CreateRefreshToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }
}
