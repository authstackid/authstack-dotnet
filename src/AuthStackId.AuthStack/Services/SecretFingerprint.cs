using System.Security.Cryptography;
using System.Text;

namespace AuthStackId.AuthStack.Services;

/// <summary>
/// A short, one-way name for a secret: enough to tell two of them apart, or to match a line in the
/// log to a row in the admin area, and no use to anyone who wants to be that secret.
/// </summary>
/// <remarks>
/// A session id is the refresh cookie itself, so it never goes in a log, an audit entry or an admin
/// response. Where one of those needs to say which session it means, it says this instead. Eight hex
/// characters is 32 bits: it names a session among the few a person has, and cannot be run backwards.
/// </remarks>
internal static class SecretFingerprint
{
    /// <summary>First 8 hex characters of the value's SHA-256, lower case.</summary>
    internal static string Of(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..8].ToLowerInvariant();
}
