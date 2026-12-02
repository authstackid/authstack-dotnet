using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Web;
using System.Xml;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A SAML identity provider for tests: a signing certificate of its own, and responses built and
/// signed here, on the Response, the Assertion, both or neither, with every field a test may need wrong.</summary>
internal sealed class SamlTestIdp : IDisposable
{
    public const string EntityId = "https://idp.example.test/saml";
    public const string SsoUrl = "https://idp.example.test/sso";
    public const string SpEntityId = "https://app.example.test";
    public const string ProviderId = "acme";
    public const string CallbackUrl = "http://localhost/authstack/saml/acme/callback";

    public const string ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    public const string AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";

    public const string EmailFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    public const string PersistentFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    public const string TransientFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

    private SamlTestIdp(X509Certificate2 certificate) => Certificate = certificate;

    /// <summary>The IdP's signing certificate, with its private key.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>The certificate as PEM, as an app's IdpCertificate setting holds it.</summary>
    public string CertificatePem => Certificate.ExportCertificatePem();

    public static SamlTestIdp Create() => new(NewCertificate("CN=Test SAML IdP"));

    /// <summary>A self-signed RSA certificate with its key, valid from a day ago for a year unless told otherwise.</summary>
    public static X509Certificate2 NewCertificate(string subject, DateTimeOffset? notAfter = null, DateTimeOffset? notBefore = null)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(notBefore ?? now.AddDays(-1), notAfter ?? now.AddYears(1));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>The settings of a SAML entry that trusts this IdP, under <c>AuthStack:Providers:acme</c>.</summary>
    public Dictionary<string, string?> Settings(string id = ProviderId) => new()
    {
        [$"AuthStack:Providers:{id}:Type"] = "saml",
        [$"AuthStack:Providers:{id}:SpEntityId"] = SpEntityId,
        [$"AuthStack:Providers:{id}:IdpEntityId"] = EntityId,
        [$"AuthStack:Providers:{id}:SsoUrl"] = SsoUrl,
        [$"AuthStack:Providers:{id}:IdpCertificate"] = CertificatePem,
        [$"AuthStack:Providers:{id}:EmailDomains:0"] = "acme.com",
    };

    /// <summary>The IdP's metadata, as its metadata URL serves it: its entity ID, its signing certificate,
    /// and its sign-in URL in both bindings.</summary>
    public string MetadataXml() =>
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" " +
        $"xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"{EntityId}\">" +
        "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">" +
        "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
        Convert.ToBase64String(Certificate.RawData) +
        "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
        $"<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{SsoUrl}/post\"/>" +
        $"<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{SsoUrl}\"/>" +
        "</md:IDPSSODescriptor></md:EntityDescriptor>";

    /// <summary>A response, signed as <paramref name="options"/> says, as an XML document a test may
    /// change further before <see cref="Encode"/>.</summary>
    public XmlDocument Build(SamlResponseOptions options)
    {
        var now = options.Now ?? DateTimeOffset.UtcNow;
        var assertionId = "_a" + Guid.NewGuid().ToString("N");
        var inResponseTo = options.InResponseTo is null ? "" : $" InResponseTo=\"{options.InResponseTo}\"";
        var scdInResponseTo = options.InResponseTo is null || !options.InResponseToInAssertion
            ? "" : $" InResponseTo=\"{options.InResponseTo}\"";
        var destination = options.Destination is null ? "" : $" Destination=\"{options.Destination}\"";
        var responseIssuer = options.ResponseIssuer is null ? "" : $"<saml:Issuer>{options.ResponseIssuer}</saml:Issuer>";
        var subStatus = options.SubStatus is null ? "" : $"<samlp:StatusCode Value=\"{options.SubStatus}\"/>";
        var statusMessage = options.StatusMessage is null ? "" : $"<samlp:StatusMessage>{options.StatusMessage}</samlp:StatusMessage>";
        var nameIdFormat = options.NameIdFormat is null ? "" : $" Format=\"{options.NameIdFormat}\"";
        var recipient = options.Recipient is null ? "" : $" Recipient=\"{options.Recipient}\"";
        var audience = options.Audience is null
            ? ""
            : $"<saml:AudienceRestriction><saml:Audience>{options.Audience}</saml:Audience></saml:AudienceRestriction>";
        var attributes = options.Attributes.Count == 0
            ? ""
            : "<saml:AttributeStatement>" + string.Concat(options.Attributes.Select(a =>
                  $"<saml:Attribute Name=\"{a.Key}\">" +
                  string.Concat(a.Value.Select(v => $"<saml:AttributeValue>{v}</saml:AttributeValue>")) +
                  "</saml:Attribute>")) + "</saml:AttributeStatement>";

        var assertion = options.Status != "urn:oasis:names:tc:SAML:2.0:status:Success" ? "" :
            $"<saml:Assertion xmlns:saml=\"{AssertionNs}\" ID=\"{assertionId}\" Version=\"2.0\" IssueInstant=\"{Time(now)}\">" +
            $"<saml:Issuer>{options.Issuer}</saml:Issuer>" +
            "<saml:Subject>" +
            $"<saml:NameID{nameIdFormat}>{options.NameId}</saml:NameID>" +
            $"<saml:SubjectConfirmation Method=\"{options.ConfirmationMethod}\">" +
            $"<saml:SubjectConfirmationData{scdInResponseTo}{recipient} NotOnOrAfter=\"{Time(options.ConfirmationNotOnOrAfter ?? now.AddMinutes(5))}\"/>" +
            "</saml:SubjectConfirmation>" +
            "</saml:Subject>" +
            $"<saml:Conditions NotBefore=\"{Time(options.NotBefore ?? now.AddMinutes(-1))}\" NotOnOrAfter=\"{Time(options.NotOnOrAfter ?? now.AddMinutes(5))}\">" +
            audience +
            "</saml:Conditions>" +
            $"<saml:AuthnStatement AuthnInstant=\"{Time(now)}\" SessionIndex=\"{assertionId}\">" +
            "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>" +
            "</saml:AuthnStatement>" +
            attributes +
            "</saml:Assertion>";

        var xml =
            $"<samlp:Response xmlns:samlp=\"{ProtocolNs}\" xmlns:saml=\"{AssertionNs}\" ID=\"_r{Guid.NewGuid():N}\" " +
            $"Version=\"2.0\" IssueInstant=\"{Time(now)}\"{destination}{inResponseTo}>" +
            responseIssuer +
            $"<samlp:Status><samlp:StatusCode Value=\"{options.Status}\">{subStatus}</samlp:StatusCode>{statusMessage}</samlp:Status>" +
            assertion +
            "</samlp:Response>";

        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(xml);

        var signer = options.SignWith ?? Certificate;
        if (options.SignAssertion && document.DocumentElement![ "Assertion", AssertionNs] is { } assertionElement)
            Sign(assertionElement, signer, options.SignatureMethod);
        if (options.SignResponse)
            Sign(document.DocumentElement!, signer, options.SignatureMethod);
        return document;
    }

    /// <summary>A response as the IdP's form posts it: base64.</summary>
    public string Response(SamlResponseOptions options) => Encode(Build(options));

    public static string Encode(XmlDocument document) => Encode(document.OuterXml);

    public static string Encode(string xml) => Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));

    /// <summary>Signs an element as IdPs do: an enveloped signature right after its Issuer, exclusive
    /// canonicalization, the certificate in its KeyInfo.</summary>
    public static void Sign(XmlElement element, X509Certificate2 certificate, string signatureMethod = SignedXml.XmlDsigRSASHA256Url)
    {
        var signed = new SignedXml(element) { SigningKey = certificate.GetRSAPrivateKey() };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = signatureMethod;
        var reference = new Reference("#" + element.GetAttribute("ID"))
        {
            DigestMethod = signatureMethod == SignedXml.XmlDsigRSASHA1Url ? SignedXml.XmlDsigSHA1Url : SignedXml.XmlDsigSHA256Url,
        };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.KeyInfo = new KeyInfo();
        signed.KeyInfo.AddClause(new KeyInfoX509Data(certificate));
        signed.ComputeSignature();

        var issuer = element["Issuer", AssertionNs];
        var signature = element.OwnerDocument.ImportNode(signed.GetXml(), true);
        if (issuer is null)
            element.PrependChild(signature);
        else
            element.InsertAfter(signature, issuer);
    }

    /// <summary>The AuthnRequest in the URL the login route redirects to: its id, the callback it names,
    /// the NameID format it asks for, and whether it is signed.</summary>
    public static SentRequest ReadRequest(Uri redirect)
    {
        var query = HttpUtility.ParseQueryString(redirect.Query);
        var deflated = Convert.FromBase64String(query["SAMLRequest"]!);
        using var inflate = new DeflateStream(new MemoryStream(deflated), CompressionMode.Decompress);
        using var reader = new StreamReader(inflate, Encoding.UTF8);
        var document = new XmlDocument();
        document.LoadXml(reader.ReadToEnd());
        var root = document.DocumentElement!;
        var policy = root["NameIDPolicy", ProtocolNs];
        return new SentRequest(
            root.GetAttribute("ID"),
            root.GetAttribute("AssertionConsumerServiceURL"),
            root.GetAttribute("ProtocolBinding"),
            policy?.GetAttribute("Format"),
            root["Issuer", AssertionNs]?.InnerText,
            root.GetAttribute("ForceAuthn"),
            query["Signature"] is not null,
            query["RelayState"]);
    }

    public void Dispose() => Certificate.Dispose();

    private static string Time(DateTimeOffset time) =>
        time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}

/// <summary>What a test IdP's response says. The defaults make a response the app accepts: a person at
/// acme.com, for the test entry's SP entity ID and callback, signed on the assertion.</summary>
public sealed record SamlResponseOptions
{
    public string? InResponseTo { get; init; }
    public bool InResponseToInAssertion { get; init; } = true;
    public string? Destination { get; init; } = SamlTestIdp.CallbackUrl;
    public string? Recipient { get; init; } = SamlTestIdp.CallbackUrl;
    public string? Audience { get; init; } = SamlTestIdp.SpEntityId;
    public string Issuer { get; init; } = SamlTestIdp.EntityId;
    public string? ResponseIssuer { get; init; } = SamlTestIdp.EntityId;
    public string NameId { get; init; } = "ann@acme.com";
    public string? NameIdFormat { get; init; } = SamlTestIdp.EmailFormat;
    public Dictionary<string, string[]> Attributes { get; init; } = new() { ["displayName"] = ["Ann Example"] };
    public string Status { get; init; } = "urn:oasis:names:tc:SAML:2.0:status:Success";
    public string? SubStatus { get; init; }
    public string? StatusMessage { get; init; }
    public string ConfirmationMethod { get; init; } = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    public DateTimeOffset? Now { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public DateTimeOffset? NotOnOrAfter { get; init; }
    public DateTimeOffset? ConfirmationNotOnOrAfter { get; init; }
    public bool SignResponse { get; init; }
    public bool SignAssertion { get; init; } = true;
    public X509Certificate2? SignWith { get; init; }
    public string SignatureMethod { get; init; } = SignedXml.XmlDsigRSASHA256Url;
}

/// <summary>An AuthnRequest as the login route sent it.</summary>
internal sealed record SentRequest(
    string Id, string AssertionConsumerServiceUrl, string ProtocolBinding, string? NameIdFormat, string? Issuer,
    string ForceAuthn, bool IsSigned, string? RelayState);
