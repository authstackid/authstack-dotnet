using AuthStackId.AuthStack.Endpoints;

namespace AuthStackId.AuthStack.Saml;

/// <summary>Who a checked SAML assertion names: the address the account is found by, the subject kept
/// with the provider identity, and a display name.</summary>
/// <param name="Email">The address, normalized as every sign-in method normalizes it.</param>
/// <param name="Subject">The NameID: the address for <c>emailAddress</c>, the IdP's id for the person
/// otherwise.</param>
/// <param name="Name">The display name the IdP gave, or the address.</param>
internal sealed record SamlPerson(string Email, string Subject, string Name)
{
    /// <summary>The attributes an address is read from, in order, when the NameID isn't one: the LDAP
    /// name, the plain name, the claim URI Entra uses, and the LDAP OID.</summary>
    internal static readonly string[] EmailAttributes =
    [
        "mail",
        "email",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
        "urn:oid:0.9.2342.19200300.100.1.3",
    ];

    private static readonly string[] DisplayNameAttributes =
        ["displayName", "http://schemas.microsoft.com/identity/claims/displayname"];

    private static readonly (string Given, string Family)[] NamePairs =
    [
        ("givenName", "sn"),
        ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
         "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"),
        ("firstName", "lastName"),
    ];

    /// <summary>The person an assertion names, or null when it names no address: a transient NameID, or
    /// no address in the NameID or the attributes.</summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><c>emailAddress</c>: the NameID is the address and the subject.</item>
    /// <item><c>persistent</c>: the NameID is the subject, an opaque id that survives a change of address,
    /// and the address comes from the first of <see cref="EmailAttributes"/>.</item>
    /// <item><c>transient</c>: a new id at every sign-in, which names no one. Refused.</item>
    /// <item>Any other format, <c>unspecified</c> among them: an address attribute when there is one,
    /// else the NameID when it is an address. Okta's default format is <c>unspecified</c>, with the
    /// person's username, which is their address.</item>
    /// </list>
    /// </remarks>
    /// <param name="assertion">The assertion, every check on it passed.</param>
    /// <param name="problem">Why there is no person, for the log: the format, never a value.</param>
    internal static SamlPerson? From(SamlAssertion assertion, out string problem)
    {
        problem = string.Empty;
        var format = assertion.NameIdFormat ?? SamlNameIdFormats.Unspecified;

        if (format == SamlNameIdFormats.Transient)
        {
            problem = "the NameID is transient, a new id at every sign-in. Set the IdP to send the EmailAddress " +
                      "format, or a persistent NameID with an email attribute";
            return null;
        }

        string? email;
        if (format == SamlNameIdFormats.EmailAddress)
            email = Normalized(assertion.NameId);
        else
            email = AddressFromAttributes(assertion)
                    ?? (format == SamlNameIdFormats.Persistent ? null : Normalized(assertion.NameId));

        if (email is null)
        {
            problem = format == SamlNameIdFormats.EmailAddress
                ? "the NameID has the EmailAddress format but is no address"
                : $"the NameID has format {format} and no attribute carries an address. Send one of " +
                  $"{string.Join(", ", EmailAttributes)}, or the EmailAddress NameID format";
            return null;
        }

        var subject = format == SamlNameIdFormats.EmailAddress ? email : assertion.NameId;
        return new SamlPerson(email, subject, NameOf(assertion) ?? email);
    }

    private static string? AddressFromAttributes(SamlAssertion assertion) =>
        EmailAttributes
            .Select(name => assertion.Attributes.TryGetValue(name, out var values) ? values.FirstOrDefault() : null)
            .Select(Normalized)
            .FirstOrDefault(address => address is not null);

    private static string? NameOf(SamlAssertion assertion)
    {
        foreach (var name in DisplayNameAttributes)
        {
            if (First(assertion, name) is { } displayName)
                return displayName;
        }
        foreach (var (given, family) in NamePairs)
        {
            var parts = new[] { First(assertion, given), First(assertion, family) }.OfType<string>().ToList();
            if (parts.Count > 0)
                return string.Join(' ', parts);
        }
        return null;
    }

    private static string? First(SamlAssertion assertion, string name) =>
        assertion.Attributes.TryGetValue(name, out var values)
        && values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)) is { } value
            ? value
            : null;

    private static string? Normalized(string? raw) =>
        SignInEmail.TryNormalize(raw, out var email) ? email : null;
}
