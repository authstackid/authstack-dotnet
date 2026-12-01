using System.Globalization;

namespace AuthStackId.AuthStack.Saml;

/// <summary>The address domains a SAML entry may sign in (<c>EmailDomains</c>), compared in one form:
/// lower case, ASCII, no trailing dot.</summary>
/// <remarks>
/// A domain matches itself only, never its subdomains: <c>acme.com</c> lets in <c>ann@acme.com</c> and
/// not <c>ann@eu.acme.com</c>, which an entry lists on its own if the IdP should sign it in.
/// </remarks>
internal static class SamlEmailDomains
{
    private static readonly IdnMapping Idn = new();

    /// <summary>A configured domain in the form addresses are compared in, or null when it is no domain.</summary>
    internal static string? Normalize(string? domain)
    {
        var trimmed = domain?.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Contains('@') || trimmed.Contains('*'))
            return null;
        try
        {
            var ascii = trimmed.All(char.IsAscii) ? trimmed : Idn.GetAscii(trimmed);
            return Uri.CheckHostName(ascii) == UriHostNameType.Dns ? ascii : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The domains of an entry, normalized, without the ones that are no domain (startup refuses
    /// those).</summary>
    internal static IReadOnlySet<string> Of(IEnumerable<string>? domains) =>
        (domains ?? []).Select(Normalize).OfType<string>().ToHashSet(StringComparer.Ordinal);

    /// <summary>The domain of an address, in the same form, or null when the address has none.</summary>
    internal static string? DomainOf(string email)
    {
        var at = email.LastIndexOf('@');
        return at < 0 || at == email.Length - 1 ? null : Normalize(email[(at + 1)..]);
    }
}
