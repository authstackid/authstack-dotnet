using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Services;

namespace AuthStackId.AuthStack.Providers.Oidc;

public static class PkceHelper
{
    /// <summary>Generates a PKCE code_verifier and its S256 code_challenge (RFC 7636).</summary>
    public static (string CodeVerifier, string CodeChallenge) Generate()
    {
        var verifier = SecretTokens.New();
        return (verifier, ChallengeOf(verifier));
    }

    /// <summary>The S256 challenge of a code verifier: base64url(SHA-256(ASCII(verifier))), as RFC 7636
    /// §4.2 defines it. Also how <c>/exchange</c> checks the verifier an extension redeems its sign-in
    /// with.</summary>
    internal static string ChallengeOf(string verifier) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
}
