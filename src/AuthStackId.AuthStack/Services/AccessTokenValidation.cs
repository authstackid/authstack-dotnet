using System.Security.Claims;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace AuthStackId.AuthStack.Services;

/// <summary>How an AuthStack access token is checked. AuthService.ValidateAccessToken and
/// AddAuthStackJwtBearer both use it, so AuthStack's own routes and an app's routes accept the same
/// tokens.</summary>
internal static class AccessTokenValidation
{
    /// <summary>The JWT header <c>typ</c> of every access token (RFC 9068). Required, so a token
    /// signed with the same key for another purpose doesn't pass as one.</summary>
    public const string TokenType = "at+jwt";

    /// <summary>The claim that names the user.</summary>
    public const string UserIdClaim = "sub";

    public static SymmetricSecurityKey SigningKey(AuthStackOptions options) =>
        new(Encoding.UTF8.GetBytes(options.JwtSecret));

    /// <summary>The parameters for an access token. They don't require <see cref="UserIdClaim"/>,
    /// which <see cref="NamesUser"/> checks after validation.</summary>
    public static TokenValidationParameters Parameters(AuthStackOptions options) => new()
    {
        ValidateIssuer = true,
        ValidIssuer = options.JwtIssuer,
        ValidateAudience = !string.IsNullOrEmpty(options.JwtAudience),
        ValidAudience = options.JwtAudience,
        ValidateLifetime = true,
        IssuerSigningKey = SigningKey(options),
        ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
        ValidTypes = [TokenType],
        NameClaimType = "name",
    };

    public static bool NamesUser(ClaimsPrincipal principal) =>
        !string.IsNullOrEmpty(principal.FindFirst(UserIdClaim)?.Value);
}
