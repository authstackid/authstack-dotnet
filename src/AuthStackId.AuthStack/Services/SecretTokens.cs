using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace AuthStackId.AuthStack.Services;

/// <summary>The random secrets AuthStack makes, and the hash it keeps or compares in place of one.</summary>
/// <remarks>
/// Every one-time value a sign-in hands out comes from <see cref="New"/>: a session id, a nonce, a magic
/// link's token, a CSRF or registration binding. The one exception is the id inside the state token, which
/// <see cref="AuthService"/> makes in plain base64, and which a cookie name holds only as a hash. Where only
/// a hash of a value is stored or named, such as a magic link's token, the CSRF binding in the state token,
/// or a Redis key, it is <see cref="Sha256Hex"/>. The keys derived for the state store,
/// <c>ExtensionExchange.StoreKey</c> and <c>RegistrationBinding.StoreKey</c>, use <see cref="Sha256Base64Url"/>.
/// </remarks>
internal static class SecretTokens
{
    /// <summary>The given number of random bytes in base64url without padding: 43 characters for 32
    /// bytes, safe in a URL, a cookie and a header.</summary>
    internal static string New(int byteCount = 32) =>
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(byteCount));

    /// <summary>The SHA-256 of the value's UTF-8 bytes in lower-case hex: 64 characters.</summary>
    internal static string Sha256Hex(string value) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    /// <summary>The SHA-256 of the value's UTF-8 bytes in base64url without padding: 43 characters.</summary>
    internal static string Sha256Base64Url(string value) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
