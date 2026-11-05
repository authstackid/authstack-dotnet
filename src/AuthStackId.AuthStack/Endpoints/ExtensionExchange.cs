using System.Security.Cryptography;
using System.Text;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Binds an extension's completed sign-in to the PKCE code verifier the extension started it
/// with (RFC 7636, S256).</summary>
/// <remarks>
/// <para>
/// The callback sends the extension a one-time nonce, and stores the sign-in under a key derived from
/// that nonce and the extension's challenge. <c>/exchange</c> derives the key again from the nonce and
/// the verifier it is handed, so only a caller holding both names a key that exists. A missing or
/// wrong verifier names one that doesn't: the caller gets what an unknown state gets, and the stored
/// sign-in stays for the extension.
/// </para>
/// <para>
/// The extension's own value is never a key, so every key is one the server made, and none can
/// collide with a web-flow nonce or a consumed state id. The key needs no field of its own either,
/// so every state store, and the EF Core schema, holds it as it is.
/// </para>
/// </remarks>
internal static class ExtensionExchange
{
    /// <summary>The length of an S256 challenge: a SHA-256 hash in base64url without padding.</summary>
    private const int ChallengeLength = 43;

    /// <summary>Marks the derived keys apart from server nonces, which are base64 or base64url and hold no
    /// colon.</summary>
    private const string KeyPrefix = "ext:";

    /// <summary>Whether a value has the shape of an S256 challenge: 43 base64url characters.</summary>
    public static bool IsChallenge(string value) =>
        value.Length == ChallengeLength && value.All(IsBase64UrlChar);

    /// <summary>The S256 challenge of a code verifier: base64url(SHA-256(ASCII(verifier))).</summary>
    public static string ChallengeOf(string verifier) =>
        Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    /// <summary>The state store key an extension's completed sign-in is kept under.</summary>
    /// <param name="nonce">The one-time nonce sent to the extension's redirect URI.</param>
    /// <param name="challenge">The extension's S256 challenge, from ext-connect or recomputed from
    /// the verifier at /exchange.</param>
    public static string StoreKey(string nonce, string challenge) =>
        // The challenge is always the last 43 characters and holds no '.', so the joined string is
        // unambiguous whatever the nonce holds, the caller's own state at /exchange included.
        KeyPrefix + Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes($"{nonce}.{challenge}")));

    private static bool IsBase64UrlChar(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
