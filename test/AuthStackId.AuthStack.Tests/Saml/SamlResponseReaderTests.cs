using System.Security.Cryptography.Xml;
using System.Xml;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.Saml;

/// <summary>Every check the callback makes on a SAML response, on responses built and signed here.</summary>
public sealed class SamlResponseReaderTests : IDisposable
{
    private const string RequestId = "_request1";
    private readonly SamlTestIdp _idp = SamlTestIdp.Create();
    private readonly CapturingLoggerProvider _logs = new();

    public void Dispose() => _idp.Dispose();

    private SamlResponseOptions Options => new() { InResponseTo = RequestId };

    private SamlReadResult Read(string encoded, TimeProvider? time = null)
    {
        var http = new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>();
        var entry = new ProviderEntry
        {
            Type = "saml",
            SpEntityId = SamlTestIdp.SpEntityId,
            IdpEntityId = SamlTestIdp.EntityId,
            SsoUrl = SamlTestIdp.SsoUrl,
            IdpCertificate = _idp.CertificatePem,
            EmailDomains = ["acme.com"],
        };
        var logger = _logs.CreateLogger(SamlEndpoints.LogCategory);
        var provider = new SamlProvider(SamlTestIdp.ProviderId, entry, new SamlOptions(), http, TimeProvider.System, logger);
        var idp = provider.GetIdpAsync().GetAwaiter().GetResult();
        return new SamlResponseReader(logger, time ?? TimeProvider.System).Read(encoded, provider, idp, SamlTestIdp.CallbackUrl);
    }

    private static void AssertRefused(SamlReadResult result, string code, string? reason = null)
    {
        Assert.Null(result.Assertion);
        Assert.Equal(code, result.Error);
        Assert.Equal(reason, result.Reason);
    }

    private static void AssertSetupError(SamlReadResult result, string reason) =>
        AssertRefused(result, AuthStackErrorCodes.ProviderSetupError, reason);

    // ── Accepted ──────────────────────────────────────────────────────────────

    [Fact]
    public void A_response_whose_assertion_is_signed_is_read()
    {
        var result = Read(_idp.Response(Options));

        Assert.NotNull(result.Assertion);
        Assert.Equal(RequestId, result.Assertion.InResponseTo);
        Assert.Equal("ann@acme.com", result.Assertion.NameId);
        Assert.Equal(SamlTestIdp.EmailFormat, result.Assertion.NameIdFormat);
        Assert.Equal(["Ann Example"], result.Assertion.Attributes["displayName"]);
    }

    [Fact]
    public void A_response_signed_on_the_response_alone_is_read()
    {
        var result = Read(_idp.Response(Options with { SignResponse = true, SignAssertion = false }));

        Assert.Equal("ann@acme.com", result.Assertion?.NameId);
    }

    [Fact]
    public void A_response_signed_on_both_is_read()
    {
        var result = Read(_idp.Response(Options with { SignResponse = true, SignAssertion = true }));

        Assert.Equal("ann@acme.com", result.Assertion?.NameId);
    }

    [Fact]
    public void A_persistent_name_id_is_read_with_its_attributes()
    {
        var result = Read(_idp.Response(Options with
        {
            NameId = "00u1abcd",
            NameIdFormat = SamlTestIdp.PersistentFormat,
            Attributes = new() { ["mail"] = ["ann@acme.com"] },
        }));

        Assert.Equal("00u1abcd", result.Assertion?.NameId);
        Assert.Equal(["ann@acme.com"], result.Assertion?.Attributes["mail"]);
    }

    [Fact]
    public void A_response_without_a_destination_or_a_response_issuer_is_read()
    {
        // Both are optional on the response; the assertion carries what is checked.
        var result = Read(_idp.Response(Options with { Destination = null, ResponseIssuer = null }));

        Assert.NotNull(result.Assertion);
    }

    [Fact]
    public void A_response_nobody_asked_for_is_read_with_no_request_id()
    {
        var result = Read(_idp.Response(Options with { InResponseTo = null }));

        Assert.NotNull(result.Assertion);
        Assert.Null(result.Assertion.InResponseTo);
    }

    [Fact]
    public void The_request_id_of_a_signed_response_may_be_on_the_response_alone()
    {
        var result = Read(_idp.Response(Options with
        {
            InResponseToInAssertion = false, SignResponse = true, SignAssertion = false,
        }));

        Assert.Equal(RequestId, result.Assertion?.InResponseTo);
    }

    [Theory]
    [InlineData(-90)] // expired 90 seconds ago
    [InlineData(90)]  // valid only from 90 seconds on
    public void Times_within_the_tolerance_are_accepted(int seconds)
    {
        var now = DateTimeOffset.UtcNow;
        var options = seconds < 0
            ? Options with { NotOnOrAfter = now.AddSeconds(seconds), ConfirmationNotOnOrAfter = now.AddSeconds(seconds), NotBefore = now.AddMinutes(-5) }
            : Options with { NotBefore = now.AddSeconds(seconds) };

        Assert.NotNull(Read(_idp.Response(options)).Assertion);
    }

    // ── Signatures ────────────────────────────────────────────────────────────

    [Fact]
    public void An_unsigned_response_is_refused()
    {
        var result = Read(_idp.Response(Options with { SignAssertion = false, SignResponse = false }));

        AssertSetupError(result, ProviderSetupReasons.Signature);
        Assert.Contains(_logs.Entries, e => e.Message.Contains("signed neither on the response nor on the assertion"));
    }

    [Fact]
    public void A_response_signed_with_another_key_is_refused()
    {
        using var other = SamlTestIdp.NewCertificate("CN=Someone else");

        var result = Read(_idp.Response(Options with { SignWith = other }));

        AssertSetupError(result, ProviderSetupReasons.Signature);
        Assert.Contains(_logs.Entries, e => e.Message.Contains(_idp.Certificate.Thumbprint));
    }

    [Fact]
    public void A_response_signed_with_sha1_is_refused()
    {
        var result = Read(_idp.Response(Options with { SignatureMethod = SignedXml.XmlDsigRSASHA1Url }));

        AssertSetupError(result, ProviderSetupReasons.Signature);
    }

    [Fact]
    public void A_signed_assertion_changed_after_signing_is_refused()
    {
        var document = _idp.Build(Options);
        NameId(document).InnerText = "boss@acme.com";

        AssertSetupError(Read(SamlTestIdp.Encode(document)), ProviderSetupReasons.Signature);
    }

    [Fact]
    public void A_signed_response_whose_unsigned_part_is_changed_is_refused()
    {
        var document = _idp.Build(Options with { SignResponse = true, SignAssertion = false });
        NameId(document).InnerText = "boss@acme.com";

        AssertSetupError(Read(SamlTestIdp.Encode(document)), ProviderSetupReasons.Signature);
    }

    public static TheoryData<string> MalformedSignatures => new()
    {
        "a signature value that isn't base64",
        "a digest value that isn't base64",
        "a certificate in KeyInfo that isn't base64",
        "an empty reference",
        "a reference with no URI",
    };

    [Theory]
    [MemberData(nameof(MalformedSignatures))]
    public void A_signature_that_cannot_be_read_is_refused_not_thrown(string what)
    {
        var document = _idp.Build(Options);
        var signature = Assertion(document)["Signature", SignedXml.XmlDsigNamespaceUrl]!;
        XmlElement Find(string name) => (XmlElement)signature.GetElementsByTagName(name, SignedXml.XmlDsigNamespaceUrl)[0]!;
        switch (what)
        {
            case "a signature value that isn't base64": Find("SignatureValue").InnerText = "!!not base64!!"; break;
            case "a digest value that isn't base64": Find("DigestValue").InnerText = "!!not base64!!"; break;
            case "a certificate in KeyInfo that isn't base64": Find("X509Certificate").InnerText = "!!not base64!!"; break;
            case "an empty reference": Find("Reference").SetAttribute("URI", ""); break;
            case "a reference with no URI": Find("Reference").RemoveAttribute("URI"); break;
        }

        AssertSetupError(Read(SamlTestIdp.Encode(document)), ProviderSetupReasons.Signature);
    }

    // ── Signature wrapping ────────────────────────────────────────────────────

    [Fact]
    public void An_unsigned_assertion_beside_a_signed_one_is_refused()
    {
        var document = _idp.Build(Options);
        var evil = _idp.Build(Options with { NameId = "boss@acme.com", SignAssertion = false });
        document.DocumentElement!.AppendChild(document.ImportNode(Assertion(evil), true));

        AssertRefused(Read(SamlTestIdp.Encode(document)), AuthStackErrorCodes.TokenInvalid);
    }

    [Fact]
    public void Two_signed_assertions_are_refused()
    {
        var document = _idp.Build(Options);
        var second = _idp.Build(Options with { NameId = "bob@acme.com" });
        document.DocumentElement!.AppendChild(document.ImportNode(Assertion(second), true));

        AssertRefused(Read(SamlTestIdp.Encode(document)), AuthStackErrorCodes.TokenInvalid);
    }

    [Fact]
    public void A_signed_assertion_moved_into_extensions_with_an_unsigned_one_in_its_place_is_refused()
    {
        var document = _idp.Build(Options);
        var response = document.DocumentElement!;
        var signed = Assertion(document);
        var evil = document.ImportNode(Assertion(_idp.Build(Options with { NameId = "boss@acme.com", SignAssertion = false })), true);
        var extensions = document.CreateElement("samlp", "Extensions", SamlTestIdp.ProtocolNs);
        response.ReplaceChild(evil, signed);
        extensions.AppendChild(signed);
        response.InsertBefore(extensions, response["Status", SamlTestIdp.ProtocolNs]);

        AssertSetupError(Read(SamlTestIdp.Encode(document)), ProviderSetupReasons.Signature);
    }

    [Fact]
    public void An_unsigned_assertion_around_a_signed_one_is_refused()
    {
        // The signed assertion inside the evil one's Advice: the assertion read has no signature of its
        // own, and the one inside covers another element.
        var document = _idp.Build(Options);
        var response = document.DocumentElement!;
        var signed = Assertion(document);
        var evil = (XmlElement)document.ImportNode(Assertion(_idp.Build(Options with { NameId = "boss@acme.com", SignAssertion = false })), true);
        var advice = document.CreateElement("saml", "Advice", SamlTestIdp.AssertionNs);
        response.ReplaceChild(evil, signed);
        advice.AppendChild(signed);
        evil.InsertBefore(advice, evil["AuthnStatement", SamlTestIdp.AssertionNs]);

        AssertSetupError(Read(SamlTestIdp.Encode(document)), ProviderSetupReasons.Signature);
    }

    [Fact]
    public void A_signature_copied_onto_an_unsigned_assertion_is_refused()
    {
        // The signature still references the signed assertion's id, now inside Extensions: the
        // reference is not the element it sits in.
        var document = _idp.Build(Options);
        var response = document.DocumentElement!;
        var signed = Assertion(document);
        var evil = (XmlElement)document.ImportNode(Assertion(_idp.Build(Options with { NameId = "boss@acme.com", SignAssertion = false })), true);
        var signature = signed["Signature", SignedXml.XmlDsigNamespaceUrl]!.CloneNode(true);
        evil.InsertAfter(signature, evil["Issuer", SamlTestIdp.AssertionNs]);
        var extensions = document.CreateElement("samlp", "Extensions", SamlTestIdp.ProtocolNs);
        response.ReplaceChild(evil, signed);
        extensions.AppendChild(signed);
        response.InsertBefore(extensions, response["Status", SamlTestIdp.ProtocolNs]);

        AssertSetupError(Read(SamlTestIdp.Encode(document)), ProviderSetupReasons.Signature);
    }

    [Fact]
    public void A_comment_inside_the_name_id_is_read_as_the_whole_value()
    {
        // Exclusive canonicalization drops comments, so the signature still holds with one inserted;
        // a reader that took the first text node would see victim@acme.com.
        var document = _idp.Build(Options with { NameId = "victim@acme.com.evil.com" });
        var nameId = NameId(document);
        var text = nameId.FirstChild!;
        nameId.RemoveChild(text); // the text alone: RemoveAll would take the Format attribute too
        nameId.AppendChild(document.CreateTextNode("victim@acme.com"));
        nameId.AppendChild(document.CreateComment(""));
        nameId.AppendChild(document.CreateTextNode(".evil.com"));
        Assert.Equal("victim@acme.com.evil.com", text.Value);

        var result = Read(SamlTestIdp.Encode(document));

        Assert.True(result.Assertion is not null, _logs.Dump());
        Assert.Equal("victim@acme.com.evil.com", result.Assertion.NameId);
    }

    // ── XML ───────────────────────────────────────────────────────────────────

    [Fact]
    public void A_response_with_a_doctype_is_refused()
    {
        var xml = _idp.Build(Options).OuterXml;
        var withDoctype = "<!DOCTYPE samlp:Response [<!ENTITY who \"boss@acme.com\">]>" + xml;

        AssertRefused(Read(SamlTestIdp.Encode(withDoctype)), AuthStackErrorCodes.TokenInvalid);
    }

    [Fact]
    public void A_response_with_an_external_entity_is_refused()
    {
        var xml = _idp.Build(Options).OuterXml.Replace("ann@acme.com", "&xxe;");
        var withEntity = "<!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>" + xml;

        AssertRefused(Read(SamlTestIdp.Encode(withEntity)), AuthStackErrorCodes.TokenInvalid);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not base64!")]
    public void A_missing_or_unreadable_response_is_refused(string encoded) =>
        AssertRefused(Read(encoded), AuthStackErrorCodes.TokenInvalid);

    [Fact]
    public void Xml_that_is_no_saml_response_is_refused() =>
        AssertRefused(Read(SamlTestIdp.Encode("<html><body>hello</body></html>")), AuthStackErrorCodes.TokenInvalid);

    [Fact]
    public void An_encrypted_assertion_is_refused_as_a_provider_error()
    {
        var document = _idp.Build(Options);
        var response = document.DocumentElement!;
        var encrypted = document.CreateElement("saml", "EncryptedAssertion", SamlTestIdp.AssertionNs);
        response.ReplaceChild(encrypted, Assertion(document));

        AssertRefused(Read(SamlTestIdp.Encode(document)), AuthStackErrorCodes.ProviderError);
    }

    // ── Setup checks ──────────────────────────────────────────────────────────

    [Fact]
    public void An_assertion_from_another_issuer_is_refused()
    {
        var result = Read(_idp.Response(Options with { Issuer = "https://other-idp.example.test" }));

        AssertSetupError(result, ProviderSetupReasons.Issuer);
        Assert.Contains(_logs.Entries, e => e.Message.Contains("https://other-idp.example.test") && e.Message.Contains(SamlTestIdp.EntityId));
    }

    [Fact]
    public void A_response_from_another_issuer_is_refused() =>
        AssertSetupError(Read(_idp.Response(Options with { ResponseIssuer = "https://other-idp.example.test" })), ProviderSetupReasons.Issuer);

    [Fact]
    public void An_assertion_for_another_audience_is_refused()
    {
        var result = Read(_idp.Response(Options with { Audience = "https://wrong.example.test" }));

        AssertSetupError(result, ProviderSetupReasons.Audience);
        Assert.Contains(_logs.Entries, e =>
            e.Level == LogLevel.Warning && e.Message.Contains("https://wrong.example.test") && e.Message.Contains(SamlTestIdp.SpEntityId));
    }

    [Fact]
    public void An_assertion_with_no_audience_is_refused() =>
        AssertSetupError(Read(_idp.Response(Options with { Audience = null })), ProviderSetupReasons.Audience);

    [Fact]
    public void A_response_for_another_destination_is_refused() =>
        AssertSetupError(Read(_idp.Response(Options with { Destination = "https://evil.example.test/callback" })), ProviderSetupReasons.Recipient);

    [Fact]
    public void An_assertion_for_another_recipient_is_refused() =>
        AssertSetupError(Read(_idp.Response(Options with { Recipient = "https://evil.example.test/callback" })), ProviderSetupReasons.Recipient);

    [Fact]
    public void An_assertion_with_no_recipient_is_refused() =>
        AssertSetupError(Read(_idp.Response(Options with { Recipient = null })), ProviderSetupReasons.Recipient);

    [Fact]
    public void An_assertion_confirmed_by_another_method_than_bearer_is_refused() =>
        AssertRefused(
            Read(_idp.Response(Options with { ConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key" })),
            AuthStackErrorCodes.TokenInvalid);

    [Fact]
    public void An_expired_assertion_is_refused_and_the_log_gives_the_difference()
    {
        var now = DateTimeOffset.UtcNow;
        var result = Read(_idp.Response(Options with
        {
            NotBefore = now.AddMinutes(-10), NotOnOrAfter = now.AddSeconds(-167), ConfirmationNotOnOrAfter = now.AddMinutes(5),
        }));

        AssertSetupError(result, ProviderSetupReasons.Clock);
        var line = Assert.Single(_logs.Entries, e => e.Message.Contains("expired"));
        Assert.Matches(@"expired 16[78] seconds ago \(NotOnOrAfter \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ, server UTC", line.Message);
        Assert.Contains("NTP", line.Message);
    }

    [Fact]
    public void An_assertion_not_yet_valid_is_refused()
    {
        var result = Read(_idp.Response(Options with { NotBefore = DateTimeOffset.UtcNow.AddMinutes(4) }));

        AssertSetupError(result, ProviderSetupReasons.Clock);
        Assert.Contains(_logs.Entries, e => e.Message.Contains("is not valid for another"));
    }

    [Fact]
    public void A_confirmation_that_expired_is_refused() =>
        AssertSetupError(
            Read(_idp.Response(Options with { ConfirmationNotOnOrAfter = DateTimeOffset.UtcNow.AddMinutes(-3) })),
            ProviderSetupReasons.Clock);

    // ── Status ────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("urn:oasis:names:tc:SAML:2.0:status:RequestDenied")]
    [InlineData("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed")]
    public void A_denied_sign_in_is_provider_denied(string subStatus)
    {
        var result = Read(_idp.Response(Options with
        {
            Status = "urn:oasis:names:tc:SAML:2.0:status:Responder", SubStatus = subStatus, StatusMessage = "No.",
        }));

        AssertRefused(result, AuthStackErrorCodes.ProviderDenied);
        Assert.Contains(_logs.Entries, e => e.Message.Contains(subStatus) && e.Message.Contains("No."));
    }

    [Fact]
    public void A_refused_name_id_policy_is_a_setup_error() =>
        AssertSetupError(Read(_idp.Response(Options with
        {
            Status = "urn:oasis:names:tc:SAML:2.0:status:Requester",
            SubStatus = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy",
        })), ProviderSetupReasons.NameId);

    [Fact]
    public void Any_other_failed_status_is_a_provider_error() =>
        AssertRefused(
            Read(_idp.Response(Options with { Status = "urn:oasis:names:tc:SAML:2.0:status:Responder" })),
            AuthStackErrorCodes.ProviderError);

    // ── The request id ────────────────────────────────────────────────────────

    [Fact]
    public void A_request_id_only_outside_what_is_signed_is_refused()
    {
        // The assertion alone is signed, and the request id is on the response: anyone could set it.
        var result = Read(_idp.Response(Options with { InResponseToInAssertion = false }));

        AssertRefused(result, AuthStackErrorCodes.TokenInvalid);
    }

    [Fact]
    public void A_response_and_an_assertion_that_answer_different_requests_are_refused()
    {
        var document = _idp.Build(Options with { SignAssertion = true });
        document.DocumentElement!.SetAttribute("InResponseTo", "_another");

        AssertRefused(Read(SamlTestIdp.Encode(document)), AuthStackErrorCodes.TokenInvalid);
    }

    // ── What the log never carries ────────────────────────────────────────────

    [Fact]
    public void The_log_never_carries_a_name_id_or_an_attribute_value()
    {
        Read(_idp.Response(Options with
        {
            NameId = "opaque-subject-4711",
            NameIdFormat = SamlTestIdp.PersistentFormat,
            Attributes = new() { ["mail"] = ["ann@acme.com"], ["department"] = ["secret-dept-99"] },
            Audience = "https://wrong.example.test",
        }));

        Assert.Null(_logs.FindLeak("opaque-subject-4711"));
        Assert.Null(_logs.FindLeak("secret-dept-99"));
    }

    private static XmlElement Assertion(XmlDocument document) =>
        document.DocumentElement!["Assertion", SamlTestIdp.AssertionNs]!;

    private static XmlElement NameId(XmlDocument document) =>
        Assertion(document)["Subject", SamlTestIdp.AssertionNs]!["NameID", SamlTestIdp.AssertionNs]!;
}
