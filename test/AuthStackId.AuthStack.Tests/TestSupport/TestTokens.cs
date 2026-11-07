using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Tokens signed with the test JwtSecret and issuer, as anything holding the secret could
/// sign them: for checking that a token passes on more than its signature.</summary>
public static class TestTokens
{
    public const string Secret = "test-secret-must-be-at-least-32-chars!!";
    public const string Issuer = "test-issuer";

    /// <param name="type">The header <c>typ</c>; null leaves the handler's default, <c>JWT</c>.</param>
    public static string SignWithSecret(string? type, Dictionary<string, object> claims) =>
        new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Claims = claims,
            TokenType = type,
            Expires = DateTime.UtcNow.AddMinutes(5),
            Issuer = Issuer,
            SigningCredentials = new SigningCredentials(
                new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Secret)), SecurityAlgorithms.HmacSha256),
        });
}
