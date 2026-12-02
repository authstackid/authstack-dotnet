using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Saml;

/// <summary>Reads what a SAML response says beside what the app expects, for the record of attempts:
/// every value a check compares, read whether the checks pass or not, so the record can tell which one
/// failed and why.</summary>
/// <remarks>
/// <para>
/// Nothing about the person is kept: not the assertion XML, not an attribute value, not the NameID. The
/// names of the attributes are kept, and the NameID's format; the address's domain is added by the
/// callback once the person is read.
/// </para>
/// <para>
/// The response is whatever the sender wrote, signed or not, and the callback takes anyone's posts. So
/// each value is cut to a length, and lists to a count, and none of it decides anything: it is shown to
/// the app's admin, as the IdP's word.
/// </para>
/// </remarks>
internal static class SamlResponseFacts
{
    /// <summary>The longest value kept, in characters. An entity ID or a URL is well under it.</summary>
    internal const int MaxValueLength = 512;

    /// <summary>The most audiences or attribute names kept.</summary>
    internal const int MaxListCount = 50;

    // A certificate is 1 to 3 kilobytes of base64; anything far larger is no certificate to read.
    private const int MaxCertificateLength = 20_000;

    private const string ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string StatusPrefix = "urn:oasis:names:tc:SAML:2.0:status:";
    private const string BearerMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    /// <summary>The facts of a parsed response.</summary>
    /// <param name="response">The response's root element.</param>
    /// <param name="provider">The provider it was posted to.</param>
    /// <param name="idp">The IdP as the app knows it.</param>
    internal static SamlFacts Read(XmlElement response, SamlProvider provider, SamlIdp idp)
    {
        var assertion = Children(response, "Assertion", AssertionNs).FirstOrDefault();
        var subject = assertion is null ? null : Child(assertion, "Subject", AssertionNs);
        var confirmationData = subject?.ChildNodes.OfType<XmlElement>()
            .Where(e => e.LocalName == "SubjectConfirmation" && e.NamespaceURI == AssertionNs
                        && e.GetAttribute("Method") == BearerMethod)
            .Select(e => Child(e, "SubjectConfirmationData", AssertionNs))
            .FirstOrDefault(e => e is not null);
        var conditions = assertion is null ? null : Child(assertion, "Conditions", AssertionNs);
        var nameId = subject is null ? null : Child(subject, "NameID", AssertionNs);
        var statusCode = Child(response, "Status", ProtocolNs) is { } status ? Child(status, "StatusCode", ProtocolNs) : null;

        var responseSigned = Signature(response) is not null;
        var assertionSigned = assertion is not null && Signature(assertion) is not null;

        return new SamlFacts
        {
            RequestId = Clip(Attribute(response, "InResponseTo") ?? (confirmationData is null ? null : Attribute(confirmationData, "InResponseTo"))),
            Issuer = Clip(Text(assertion is null ? null : Child(assertion, "Issuer", AssertionNs))
                          ?? Text(Child(response, "Issuer", AssertionNs))),
            ExpectedIssuer = idp.EntityId,
            Audiences = conditions is null
                ? []
                : Children(conditions, "AudienceRestriction", AssertionNs)
                    .SelectMany(r => Children(r, "Audience", AssertionNs))
                    .Select(e => Clip(e.InnerText.Trim())!)
                    .Take(MaxListCount)
                    .ToList(),
            ExpectedAudience = provider.SpEntityId,
            Destination = Clip(Attribute(response, "Destination")),
            Recipient = Clip(confirmationData is null ? null : Attribute(confirmationData, "Recipient")),
            Status = StatusName(statusCode is null ? null : Attribute(statusCode, "Value")),
            SubStatus = StatusName(statusCode is not null && Child(statusCode, "StatusCode", ProtocolNs) is { } inner
                ? Attribute(inner, "Value")
                : null),
            StatusMessage = Clip(Text(Child(response, "Status", ProtocolNs) is { } s ? Child(s, "StatusMessage", ProtocolNs) : null)),
            Encrypted = Children(response, "EncryptedAssertion", AssertionNs).Any(),
            Signed = (responseSigned, assertionSigned) switch
            {
                (true, true) => "both",
                (true, false) => "response",
                (false, true) => "assertion",
                _ => "neither",
            },
            SigningCertificate = CertificateIn(Signature(response)) ?? (assertion is null ? null : CertificateIn(Signature(assertion))),
            TrustedCertificates = idp.SigningCertificates.Select(Fact).ToList(),
            NotBefore = Clip(conditions is null ? null : Attribute(conditions, "NotBefore")),
            NotOnOrAfter = Earliest(
                conditions is null ? null : Attribute(conditions, "NotOnOrAfter"),
                confirmationData is null ? null : Attribute(confirmationData, "NotOnOrAfter")),
            NameIdFormat = Clip(nameId is null ? null : Attribute(nameId, "Format")),
            AttributeNames = assertion is null
                ? []
                : Children(assertion, "AttributeStatement", AssertionNs)
                    .SelectMany(s => Children(s, "Attribute", AssertionNs))
                    .Select(a => Clip(Attribute(a, "Name")))
                    .OfType<string>()
                    .Distinct(StringComparer.Ordinal)
                    .Take(MaxListCount)
                    .ToList(),
        };
    }

    /// <summary>A certificate as the record keeps it.</summary>
    internal static SamlCertificateFact Fact(X509Certificate2 certificate) => new(
        certificate.Thumbprint,
        new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero).ToString("O"),
        new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero).ToString("O"));

    private static SamlCertificateFact? CertificateIn(XmlElement? signature)
    {
        var text = signature?.GetElementsByTagName("X509Certificate", SignedXml.XmlDsigNamespaceUrl)
            .OfType<XmlElement>().FirstOrDefault()?.InnerText;
        if (text is null || text.Length > MaxCertificateLength || !SamlCertificates.TryRead(text, out var certificate))
            return null;
        using (certificate)
            return Fact(certificate);
    }

    private static string? Earliest(string? first, string? second)
    {
        if (first is null || second is null)
            return Clip(first ?? second);
        try
        {
            return Clip(XmlConvert.ToDateTimeOffset(first) <= XmlConvert.ToDateTimeOffset(second) ? first : second);
        }
        catch (FormatException)
        {
            return Clip(first);
        }
    }

    private static string? StatusName(string? value) =>
        Clip(value?.StartsWith(StatusPrefix, StringComparison.Ordinal) == true ? value[StatusPrefix.Length..] : value);

    private static XmlElement? Signature(XmlElement element) =>
        Children(element, "Signature", SignedXml.XmlDsigNamespaceUrl).FirstOrDefault();

    private static IEnumerable<XmlElement> Children(XmlElement parent, string localName, string ns) =>
        parent.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == localName && e.NamespaceURI == ns);

    private static XmlElement? Child(XmlElement parent, string localName, string ns) =>
        Children(parent, localName, ns).FirstOrDefault();

    private static string? Text(XmlElement? element) => element?.InnerText.Trim();

    private static string? Attribute(XmlElement element, string name) => element.GetAttributeNode(name)?.Value;

    private static string? Clip(string? value) =>
        value is null || value.Length <= MaxValueLength ? value : value[..MaxValueLength];
}
