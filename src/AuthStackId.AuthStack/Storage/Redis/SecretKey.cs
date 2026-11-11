using System.Security.Cryptography;
using System.Text;

namespace AuthStackId.AuthStack.Storage.Redis;

/// <summary>Names a Redis key after a secret without putting the secret in it.</summary>
/// <remarks>
/// StackExchange.Redis keeps the key of a failed command in <c>Exception.Data</c>, and a host cannot
/// switch that off: <c>IncludeDetailInExceptions = false</c> leaves it in <c>Redis-Message</c>. A log
/// sink that serialises <c>Exception.Data</c> then writes it out. A session id is the refresh cookie
/// and a nonce stands in for a sign-in, so a key holds the SHA-256 of one, never the value. What a key
/// stores is not part of that exception, and still carries the id where the store needs it.
/// </remarks>
internal static class SecretKey
{
    /// <summary>The SHA-256 of the secret in lower-case hex, 64 characters.</summary>
    internal static string Of(string secret) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret))).ToLowerInvariant();
}
