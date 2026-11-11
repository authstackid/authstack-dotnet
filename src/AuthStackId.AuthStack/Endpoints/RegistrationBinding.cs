using System.Security.Cryptography;
using System.Text;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Binds a pending registration to the browser that signed in, so the state in its URL is of no
/// use to anyone else.</summary>
/// <remarks>
/// <para>
/// A new person has proved their address at the callback, but has no account until they confirm at
/// <c>/register</c>. The state that names that registration travels in a URL fragment, and a URL is
/// easy to leak: an analytics script on the callback page, a screen share, a link pasted into a chat.
/// Until it is spent, whoever holds the state could finish the registration, or learn the address at
/// <c>/exchange</c>.
/// </para>
/// <para>
/// So the callback also hands the browser a secret in an HttpOnly cookie (<c>RegistrationCookieName</c>)
/// and stores the registration under a key derived from the state and that secret. <c>/exchange</c> and
/// <c>/register</c> derive the key again from the state in the body and the cookie of the request. A
/// request from another browser has no cookie, or one of its own, and names a key that doesn't exist:
/// it gets what an unknown state gets, and the registration stays for its browser, as an extension's
/// sign-in does (<see cref="ExtensionExchange"/>).
/// </para>
/// <para>
/// The key needs no field of its own, so every state store, and the EF Core schema, holds it as it is.
/// The cookie is not the state: it is never in a URL or a body, and the page cannot read it.
/// </para>
/// </remarks>
internal static class RegistrationBinding
{
    /// <summary>Marks the derived keys apart from server nonces, which are base64 or base64url and hold no
    /// colon, and from an extension's (<c>ext:</c>).</summary>
    private const string KeyPrefix = "reg:";

    /// <summary>How long the cookie and the pending registration last: the state stores' lifetime.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    /// <summary>The state store key a pending registration is kept under.</summary>
    /// <param name="state">The state sent to the frontend, which names the registration.</param>
    /// <param name="binding">The secret the browser holds in its registration cookie.</param>
    public static string StoreKey(string state, string binding) =>
        // The binding is base64url, so it holds no '.', and the joined string is unambiguous
        // whatever the caller's own state holds.
        KeyPrefix + Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes($"{state}.{binding}")))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
