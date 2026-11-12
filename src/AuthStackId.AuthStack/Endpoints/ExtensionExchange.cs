using AuthStackId.AuthStack.Services;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Binds an extension's completed sign-in to the PKCE code verifier the extension started it
/// with (RFC 7636, S256).</summary>
/// <remarks>
/// <para>
/// The callback sends the extension a one-time nonce, and stores the sign-in under a key derived from
/// that nonce and the extension's challenge. <c>/exchange</c> derives the key again from the nonce and
/// the verifier it is handed, so only a caller holding both names a key that exists. The challenge is no
/// secret, so the key itself can be worked out from the nonce; the sign-in is therefore a kind of its own
/// in the state store (<c>TakeExtensionSignInAsync</c>), which <c>/exchange</c> reaches only with a
/// verifier, and the key named as a state is no sign-in. A missing or wrong verifier gets what an unknown
/// state gets, and the stored sign-in stays for the extension.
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

    /// <summary>The state store key an extension's completed sign-in is kept under.</summary>
    /// <param name="nonce">The one-time nonce sent to the extension's redirect URI.</param>
    /// <param name="challenge">The extension's S256 challenge, from ext-connect or recomputed from
    /// the verifier at /exchange.</param>
    public static string StoreKey(string nonce, string challenge) =>
        // The challenge is always the last 43 characters and holds no '.', so the joined string is
        // unambiguous whatever the nonce holds, the caller's own state at /exchange included.
        KeyPrefix + SecretTokens.Sha256Base64Url($"{nonce}.{challenge}");

    private static bool IsBase64UrlChar(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
}
