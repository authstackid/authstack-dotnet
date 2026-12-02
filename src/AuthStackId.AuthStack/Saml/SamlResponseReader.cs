using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using AuthStackId.AuthStack.Endpoints;
using ITfoxtec.Identity.Saml2.Cryptography;
using ITfoxtec.Identity.Saml2.Schemas;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Saml;

/// <summary>Reads the <c>SAMLResponse</c> an IdP posts to the callback and makes every check on it, in
/// order, each logged by name with the expected and received values: the status, the shape, the issuer,
/// the signature, the audience, the destination and recipient, the bearer confirmation, and the time.</summary>
/// <remarks>
/// <para>
/// The XML is parsed with DTDs prohibited and no resolver, so a DOCTYPE or an entity is refused unread
/// (XXE). The response must hold exactly one assertion, directly, and what is read is that element:
/// the signature checked is the one over it, or over the whole response, and its reference must be the
/// signed element itself (the library's <see cref="Saml2SignedXml"/>), so a signature over a decoy
/// elsewhere signs nothing that is read (signature wrapping).
/// </para>
/// <para>
/// Text is read whole: a NameID with a comment in it (<c>victim@a.com&lt;!----&gt;.evil.com</c>) is the
/// concatenation of its text, which is what the signature covers, never its first piece.
/// </para>
/// <para>
/// Nothing from the assertion reaches the log but its issuer, audiences, addresses, times, format and
/// status: never the XML, a NameID or an attribute value.
/// </para>
/// </remarks>
internal sealed class SamlResponseReader(ILogger logger, TimeProvider time)
{
    /// <summary>The longest <c>SAMLResponse</c> read, in base64 characters. A response is a few
    /// kilobytes; a megabyte is generous and keeps a flood of large posts cheap.</summary>
    internal const int MaxEncodedLength = 1_000_000;

    /// <summary>How far the assertion's times may be off the server's clock.</summary>
    internal static readonly TimeSpan ClockTolerance = TimeSpan.FromMinutes(2);

    /// <summary>The signature algorithms a response may be signed with. SHA-1 is refused.</summary>
    internal static readonly string[] SignatureAlgorithms =
    [
        Saml2SecurityAlgorithms.RsaSha256Signature,
        Saml2SecurityAlgorithms.RsaSha384Signature,
        Saml2SecurityAlgorithms.RsaSha512Signature,
        Saml2SecurityAlgorithms.RsaPssSha256Signature,
        Saml2SecurityAlgorithms.EcdsaSha256Signature,
        Saml2SecurityAlgorithms.EcdsaSha384Signature,
        Saml2SecurityAlgorithms.EcdsaSha512Signature,
    ];

    /// <summary>The canonicalizations a signature may use: exclusive, with or without comments.</summary>
    internal static readonly string[] CanonicalizationMethods =
        [SignedXml.XmlDsigExcC14NTransformUrl, SignedXml.XmlDsigExcC14NWithCommentsTransformUrl];

    private const string ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string StatusPrefix = "urn:oasis:names:tc:SAML:2.0:status:";
    private const string BearerMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    /// <summary>Reads and checks a response.</summary>
    /// <param name="encoded">The form's <c>SAMLResponse</c>, base64.</param>
    /// <param name="provider">The provider whose callback it was posted to.</param>
    /// <param name="idp">The IdP as the app knows it.</param>
    /// <param name="callbackUrl">This site's callback URL, which the response must be addressed to.</param>
    public SamlReadResult Read(string? encoded, SamlProvider provider, SamlIdp idp, string callbackUrl)
    {
        var id = provider.Id;
        if (string.IsNullOrEmpty(encoded))
        {
            logger.LogWarning("SAML callback for provider {Provider} without a SAMLResponse", id);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }
        if (encoded.Length > MaxEncodedLength)
        {
            logger.LogWarning(
                "SAML response for provider {Provider} is {Length} characters, more than the {Max} read",
                id, encoded.Length, MaxEncodedLength);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }

        XmlDocument document;
        try
        {
            document = Parse(Convert.FromBase64String(encoded));
        }
        catch (Exception ex) when (ex is FormatException or XmlException)
        {
            // A DOCTYPE lands here too: DTD processing is prohibited.
            logger.LogWarning("SAML response for provider {Provider} is not base64 XML without a DOCTYPE: {Error}", id, ex.Message);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }

        if (document.DocumentElement is not { } response
            || response.LocalName != "Response" || response.NamespaceURI != ProtocolNs
            || response.GetAttribute("Version") != "2.0")
        {
            logger.LogWarning("SAML response for provider {Provider} is not a SAML 2.0 Response", id);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }

        return Check(response, provider, idp, callbackUrl) with { Facts = SamlResponseFacts.Read(response, provider, idp) };
    }

    /// <summary>Whether a URL the response names is the one expected, as the recipient check compares them;
    /// the rules that explain a refusal compare the same way.</summary>
    internal static bool SameUrl(string received, string expected) =>
        Uri.TryCreate(received, UriKind.Absolute, out var a)
        && Uri.TryCreate(expected, UriKind.Absolute, out var b)
        && string.Equals(a.AbsoluteUri, b.AbsoluteUri, StringComparison.Ordinal);

    private SamlReadResult Check(XmlElement response, SamlProvider provider, SamlIdp idp, string callbackUrl)
    {
        var id = provider.Id;
        var responseInResponseTo = Attribute(response, "InResponseTo");
        logger.LogDebug(
            "SAML response received for provider {Provider}, InResponseTo present: {HasInResponseTo}",
            id, responseInResponseTo is not null);

        if (CheckStatus(response, id) is { } statusFailure)
            return statusFailure;

        var children = response.ChildNodes.OfType<XmlElement>().ToList();
        if (children.Any(e => e.LocalName == "EncryptedAssertion" && e.NamespaceURI == AssertionNs))
        {
            logger.LogWarning(
                "SAML response for provider {Provider} has an encrypted assertion, which AuthStack doesn't read. " +
                "Turn assertion encryption off at the IdP",
                id);
            return SamlReadResult.Fail(AuthStackErrorCodes.ProviderError);
        }
        var assertions = children.Where(e => e.LocalName == "Assertion" && e.NamespaceURI == AssertionNs).ToList();
        if (assertions.Count != 1)
        {
            logger.LogWarning(
                "SAML response for provider {Provider} has {Count} assertions directly in it; exactly one is read",
                id, assertions.Count);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }
        var assertion = assertions[0];

        if (CheckIssuer(response, assertion, idp, id) is { } issuerFailure)
            return issuerFailure;

        var responseSignature = CheckSignature(response, idp.SigningCertificates);
        var assertionSignature = CheckSignature(assertion, idp.SigningCertificates);
        if (SignatureFailure(responseSignature, assertionSignature, idp, id) is { } signatureFailure)
            return signatureFailure;

        if (CheckAudience(assertion, provider) is { } audienceFailure)
            return audienceFailure;

        var confirmation = BearerConfirmation(assertion);
        if (confirmation is null)
        {
            logger.LogWarning(
                "SAML assertion for provider {Provider} has no bearer SubjectConfirmation, the only method of the " +
                "browser sign-in profile",
                id);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }

        if (CheckRecipient(response, confirmation, callbackUrl, id) is { } recipientFailure)
            return recipientFailure;

        if (CheckTimes(assertion, confirmation, id) is { } timeFailure)
            return timeFailure;

        // The request id must come from what a signature covers: the response's attribute only when the
        // response is signed, else the one inside the signed assertion, which the profile requires anyway.
        var confirmedInResponseTo = Child(confirmation, "SubjectConfirmationData", AssertionNs) is { } confirmationData
            ? Attribute(confirmationData, "InResponseTo")
            : null;
        if (responseInResponseTo is not null && confirmedInResponseTo is not null
            && responseInResponseTo != confirmedInResponseTo)
        {
            logger.LogWarning(
                "SAML response for provider {Provider} answers one request and its assertion another", id);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }
        var inResponseTo = confirmedInResponseTo
            ?? (responseSignature.State == SignatureState.Valid ? responseInResponseTo : null);
        if (inResponseTo is null && responseInResponseTo is not null)
        {
            logger.LogWarning(
                "SAML response for provider {Provider} names its request only outside what is signed: sign the " +
                "response, or put InResponseTo in the assertion's SubjectConfirmationData",
                id);
            return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
        }

        var subject = Child(assertion, "Subject", AssertionNs);
        var nameIdElement = subject is null ? null : Child(subject, "NameID", AssertionNs);
        if (nameIdElement is null)
        {
            logger.LogWarning(
                "SAML assertion for provider {Provider} has no plain NameID (an encrypted one isn't read)", id);
            return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.NameId);
        }

        return SamlReadResult.Ok(new SamlAssertion(
            inResponseTo,
            nameIdElement.InnerText.Trim(),
            Attribute(nameIdElement, "Format"),
            Attributes(assertion)));
    }

    private static XmlDocument Parse(byte[] xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = false,
        };
        using var stream = new MemoryStream(xml);
        using var reader = XmlReader.Create(stream, settings);
        // Whitespace is kept: the signature's digest covers it.
        var document = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        document.Load(reader);
        return document;
    }

    private SamlReadResult? CheckStatus(XmlElement response, string id)
    {
        var status = Child(response, "Status", ProtocolNs);
        var code = status is null ? null : Child(status, "StatusCode", ProtocolNs);
        var top = code is null ? null : Attribute(code, "Value");
        if (top == StatusSuccess)
            return null;

        var second = code is null ? null : Child(code, "StatusCode", ProtocolNs) is { } inner ? Attribute(inner, "Value") : null;
        var message = status is null ? null : Child(status, "StatusMessage", ProtocolNs)?.InnerText;
        logger.LogWarning(
            "SAML IdP for provider {Provider} answered with status {Status} ({SubStatus}): {StatusMessage}",
            id, top ?? "(none)", second ?? "(none)", message ?? "(no message)");

        return (second?.StartsWith(StatusPrefix, StringComparison.Ordinal) == true ? second[StatusPrefix.Length..] : null) switch
        {
            "RequestDenied" or "AuthnFailed" => SamlReadResult.Fail(AuthStackErrorCodes.ProviderDenied),
            "InvalidNameIDPolicy" => SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.NameId),
            _ => SamlReadResult.Fail(AuthStackErrorCodes.ProviderError),
        };
    }

    private SamlReadResult? CheckIssuer(XmlElement response, XmlElement assertion, SamlIdp idp, string id)
    {
        // The assertion must name its issuer; the response may leave it out (SAML profiles, 4.1.4.2).
        var assertionIssuer = Child(assertion, "Issuer", AssertionNs)?.InnerText.Trim();
        var responseIssuer = Child(response, "Issuer", AssertionNs)?.InnerText.Trim();
        foreach (var (what, issuer) in new[] { ("assertion", assertionIssuer), ("response", responseIssuer) })
        {
            if (issuer == idp.EntityId || (what == "response" && issuer is null))
                continue;
            logger.LogWarning(
                "SAML {Element} for provider {Provider} has issuer {Received}, expected {Expected}",
                what, id, issuer ?? "(none)", idp.EntityId);
            return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Issuer);
        }
        return null;
    }

    private SamlReadResult? SignatureFailure(
        (SignatureState State, string? Problem) response, (SignatureState State, string? Problem) assertion,
        SamlIdp idp, string id)
    {
        foreach (var (what, check) in new[] { ("response", response), ("assertion", assertion) })
        {
            if (check.State != SignatureState.Invalid)
                continue;
            logger.LogWarning(
                "SAML {Element} signature for provider {Provider} failed: {Problem}. The app trusts the " +
                "certificates with thumbprints {Thumbprints}",
                what, id, check.Problem, string.Join(", ", idp.SigningCertificates.Select(c => c.Thumbprint)));
            return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Signature);
        }

        if (response.State == SignatureState.Valid || assertion.State == SignatureState.Valid)
            return null;

        logger.LogWarning(
            "SAML response for provider {Provider} is signed neither on the response nor on the assertion. Turn " +
            "signing on at the IdP",
            id);
        return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Signature);
    }

    private SamlReadResult? CheckAudience(XmlElement assertion, SamlProvider provider)
    {
        var conditions = Child(assertion, "Conditions", AssertionNs);
        var restrictions = conditions?.ChildNodes.OfType<XmlElement>()
            .Where(e => e.LocalName == "AudienceRestriction" && e.NamespaceURI == AssertionNs)
            .ToList() ?? [];
        // Each AudienceRestriction must name the app: the conditions all hold, or the assertion doesn't
        // (SAML core, 2.5.1.4).
        var received = restrictions
            .Select(r => r.ChildNodes.OfType<XmlElement>()
                .Where(e => e.LocalName == "Audience" && e.NamespaceURI == AssertionNs)
                .Select(e => e.InnerText.Trim())
                .ToList())
            .ToList();
        if (received.Count > 0 && received.All(audiences => audiences.Contains(provider.SpEntityId, StringComparer.Ordinal)))
            return null;

        logger.LogWarning(
            "SAML assertion for provider {Provider} is for audience {Received}, expected {Expected}",
            provider.Id, received.Count == 0 ? "(none)" : string.Join(", ", received.SelectMany(a => a)), provider.SpEntityId);
        return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Audience);
    }

    private SamlReadResult? CheckRecipient(XmlElement response, XmlElement confirmation, string callbackUrl, string id)
    {
        var destination = Attribute(response, "Destination");
        if (destination is not null && !SameUrl(destination, callbackUrl))
        {
            logger.LogWarning(
                "SAML response for provider {Provider} has Destination {Received}, expected {Expected}",
                id, destination, callbackUrl);
            return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Recipient);
        }

        var recipient = Child(confirmation, "SubjectConfirmationData", AssertionNs) is { } data ? Attribute(data, "Recipient") : null;
        if (recipient is not null && SameUrl(recipient, callbackUrl))
            return null;

        logger.LogWarning(
            "SAML assertion for provider {Provider} has Recipient {Received}, expected {Expected}",
            id, recipient ?? "(none)", callbackUrl);
        return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Recipient);
    }

    private SamlReadResult? CheckTimes(XmlElement assertion, XmlElement confirmation, string id)
    {
        var now = time.GetUtcNow();
        var conditions = Child(assertion, "Conditions", AssertionNs);
        var data = Child(confirmation, "SubjectConfirmationData", AssertionNs);

        var checks = new[]
        {
            (Name: "NotBefore", Value: conditions is null ? null : Attribute(conditions, "NotBefore"), Before: true),
            (Name: "NotOnOrAfter", Value: conditions is null ? null : Attribute(conditions, "NotOnOrAfter"), Before: false),
            (Name: "NotOnOrAfter", Value: data is null ? null : Attribute(data, "NotOnOrAfter"), Before: false),
        };
        foreach (var (name, value, before) in checks)
        {
            if (value is null)
                continue;
            DateTimeOffset limit;
            try
            {
                limit = XmlConvert.ToDateTimeOffset(value);
            }
            catch (FormatException)
            {
                logger.LogWarning("SAML assertion for provider {Provider} has a {Attribute} that is no time", id, name);
                return SamlReadResult.Fail(AuthStackErrorCodes.TokenInvalid);
            }

            var off = before ? limit - now : now - limit;
            // NotOnOrAfter is the first moment it is no longer valid, so being at it is too late.
            var outside = before ? off > ClockTolerance : off >= ClockTolerance;
            if (!outside)
                continue;

            logger.LogWarning(
                before
                    ? "Assertion from provider {Provider} is not valid for another {Seconds} seconds ({Attribute} " +
                      "{Limit:yyyy-MM-dd'T'HH:mm:ss'Z'}, server UTC {Now:yyyy-MM-dd'T'HH:mm:ss'Z'}). If this happens now and then, " +
                      "check the server's NTP sync."
                    : "Assertion from provider {Provider} expired {Seconds} seconds ago ({Attribute} " +
                      "{Limit:yyyy-MM-dd'T'HH:mm:ss'Z'}, server UTC {Now:yyyy-MM-dd'T'HH:mm:ss'Z'}). If this happens now and then, " +
                      "check the server's NTP sync.",
                id, (long)off.TotalSeconds, name, limit.UtcDateTime, now.UtcDateTime);
            return SamlReadResult.Fail(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Clock);
        }
        return null;
    }

    /// <summary>The signature directly in <paramref name="element"/>, checked against each trusted
    /// certificate by the library, which also requires its one reference to be the element itself and
    /// its algorithms to be among those allowed.</summary>
    private static (SignatureState State, string? Problem) CheckSignature(
        XmlElement element, IReadOnlyList<X509Certificate2> certificates)
    {
        var signatures = element.ChildNodes.OfType<XmlElement>()
            .Where(e => e.LocalName == "Signature" && e.NamespaceURI == SignedXml.XmlDsigNamespaceUrl)
            .ToList();
        if (signatures.Count == 0)
            return (SignatureState.Absent, null);
        if (signatures.Count > 1)
            return (SignatureState.Invalid, "it has more than one signature");

        try
        {
            foreach (var certificate in certificates)
            {
                var signed = new Saml2SignedXml(element, certificate, SignatureAlgorithms, CanonicalizationMethods);
                signed.LoadXml(signatures[0]);
                if (signed.CheckSignature())
                    return (SignatureState.Valid, null);
            }
        }
        catch (Exception ex)
        {
            // Every exception, not only the library's own: the signature is whatever the sender wrote, and
            // reading a malformed one throws what the reader of each part throws (a FormatException for a
            // value that isn't base64, an ArgumentOutOfRangeException for an empty reference). A signature
            // that can't be read is one that doesn't verify, and the callback must redirect, never fail.
            return (SignatureState.Invalid, $"it can't be read ({ex.GetType().Name}: {ex.Message})");
        }
        return (SignatureState.Invalid, "it is not signed by a certificate the app trusts");
    }

    private static XmlElement? BearerConfirmation(XmlElement assertion) =>
        Child(assertion, "Subject", AssertionNs)?.ChildNodes.OfType<XmlElement>()
            .FirstOrDefault(e => e.LocalName == "SubjectConfirmation" && e.NamespaceURI == AssertionNs
                                 && Attribute(e, "Method") == BearerMethod);

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes(XmlElement assertion)
    {
        var attributes = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var statements = assertion.ChildNodes.OfType<XmlElement>()
            .Where(e => e.LocalName == "AttributeStatement" && e.NamespaceURI == AssertionNs);
        foreach (var attribute in statements.SelectMany(s => s.ChildNodes.OfType<XmlElement>())
                     .Where(e => e.LocalName == "Attribute" && e.NamespaceURI == AssertionNs))
        {
            if (Attribute(attribute, "Name") is not { } name)
                continue;
            if (!attributes.TryGetValue(name, out var values))
                attributes[name] = values = [];
            values.AddRange(attribute.ChildNodes.OfType<XmlElement>()
                .Where(e => e.LocalName == "AttributeValue" && e.NamespaceURI == AssertionNs)
                .Select(e => e.InnerText.Trim()));
        }
        return attributes.ToDictionary(a => a.Key, a => (IReadOnlyList<string>)a.Value, StringComparer.Ordinal);
    }

    private static XmlElement? Child(XmlElement parent, string localName, string ns) =>
        parent.ChildNodes.OfType<XmlElement>().FirstOrDefault(e => e.LocalName == localName && e.NamespaceURI == ns);

    private static string? Attribute(XmlElement element, string name) =>
        element.GetAttributeNode(name)?.Value;

    private enum SignatureState
    {
        Absent,
        Valid,
        Invalid,
    }
}
