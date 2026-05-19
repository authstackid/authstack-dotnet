using System.Security.Cryptography;
using System.Text;

namespace AuthStackId.AuthStack.Providers.Oidc;

public static class PkceHelper
{
    /// <summary>Generates a PKCE code_verifier and its S256 code_challenge (RFC 7636).</summary>
    public static (string CodeVerifier, string CodeChallenge) Generate()
    {
        var verifier  = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return (verifier, challenge);
    }

    private static string Base64UrlEncode(byte[] input) =>
        Convert.ToBase64String(input)
               .TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
