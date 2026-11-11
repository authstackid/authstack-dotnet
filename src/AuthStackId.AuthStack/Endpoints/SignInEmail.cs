using System.Net.Mail;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Reads the email address of a sign-in request, where the address becomes a person's identity
/// and the key of a send limit.</summary>
internal static class SignInEmail
{
    /// <summary>The longest address SMTP carries: 254 characters (RFC 5321, section 4.5.3.1.3).</summary>
    internal const int MaxLength = 254;

    /// <summary>Trims and lower-cases <paramref name="raw"/>, and says whether what is left is one bare
    /// address.</summary>
    /// <remarks>
    /// <see cref="MailAddress"/> parses more than an address: <c>x &lt;victim@example.com&gt;</c> is a
    /// display name and an address, and a mail server delivers it to the address alone. Taken as the
    /// identity, the whole string would be a user of its own, and changing the display name would be a
    /// new key for the per-address send limit, so one inbox could be flooded from the app's own sender
    /// domain. So the address <see cref="MailAddress"/> finds must be the input, character for
    /// character. A domain that ends in a dot (<c>victim@example.com.</c>) is the root of the same
    /// domain to a mail server, so it is refused too. Other spellings of one inbox that the address
    /// carries itself, a <c>+tag</c> or a quoted local part, stay open: limiting what one client can
    /// send is the app's to do, in middleware or a gateway.
    /// </remarks>
    /// <param name="raw">The address as the request carried it.</param>
    /// <param name="email">The address to use, empty when the method returns false.</param>
    internal static bool TryNormalize(string? raw, out string email)
    {
        email = raw?.Trim().ToLowerInvariant() ?? string.Empty;
        if (email.Length is 0 or > MaxLength || email.EndsWith('.') || !MailAddress.TryCreate(email, out var parsed)
            || !string.Equals(parsed.Address, email, StringComparison.Ordinal))
        {
            email = string.Empty;
            return false;
        }
        return true;
    }
}
