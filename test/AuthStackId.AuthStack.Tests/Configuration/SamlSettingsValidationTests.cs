using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>Startup refuses a SAML entry no sign-in could work with, naming the setting to fix.</summary>
public sealed class SamlSettingsValidationTests : IDisposable
{
    private readonly SamlTestIdp _idp = SamlTestIdp.Create();

    public void Dispose() => _idp.Dispose();

    private ProviderEntry Entry() => new()
    {
        Type = "saml",
        SpEntityId = SamlTestIdp.SpEntityId,
        IdpEntityId = SamlTestIdp.EntityId,
        SsoUrl = SamlTestIdp.SsoUrl,
        IdpCertificate = _idp.CertificatePem,
        EmailDomains = ["acme.com"],
    };

    private static IReadOnlyList<string> Failures(ProviderEntry entry, string id = "acme")
    {
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            BackendUrl = "https://api.example.com",
            Providers = { [id] = entry },
        };
        var result = new AuthStackOptionsValidator().Validate(null, options);
        return result.Failures?.ToList() ?? [];
    }

    [Fact]
    public void A_complete_entry_starts() => Assert.Empty(Failures(Entry()));

    [Fact]
    public void An_entry_set_up_from_a_metadata_url_starts()
    {
        var entry = Entry();
        entry.IdpEntityId = entry.SsoUrl = entry.IdpCertificate = null;
        entry.MetadataUrl = "https://idp.example.test/metadata";

        Assert.Empty(Failures(entry));
    }

    [Fact]
    public void A_metadata_url_on_this_machine_may_be_http()
    {
        var entry = Entry();
        entry.IdpEntityId = entry.SsoUrl = entry.IdpCertificate = null;
        entry.MetadataUrl = "http://localhost:8080/realms/test/protocol/saml/descriptor";

        Assert.Empty(Failures(entry));
    }

    public static TheoryData<string, Action<ProviderEntry>, string> Refusals => new()
    {
        { "SpEntityId missing", e => e.SpEntityId = null, "AuthStack:Providers:acme:SpEntityId must be set" },
        { "no IdP at all", e => e.IdpEntityId = e.SsoUrl = e.IdpCertificate = null, "AuthStack:Providers:acme needs the IdP's metadata" },
        { "no certificate", e => e.IdpCertificate = null, "AuthStack:Providers:acme:IdpCertificate must be set" },
        { "no sign-in URL", e => e.SsoUrl = null, "AuthStack:Providers:acme:SsoUrl must be set" },
        { "no IdP entity ID", e => e.IdpEntityId = null, "AuthStack:Providers:acme:IdpEntityId must be set" },
        { "a certificate that isn't one", e => e.IdpCertificate = "not a certificate", "IdpCertificate can't be read as a certificate" },
        { "metadata URL and the three", e => e.MetadataUrl = "https://idp.example.test/metadata", "sets MetadataUrl together with" },
        { "a metadata URL over http elsewhere", e => { e.IdpEntityId = e.SsoUrl = e.IdpCertificate = null; e.MetadataUrl = "http://idp.example.test/metadata"; }, "MetadataUrl 'http://idp.example.test/metadata' must be an absolute https URL" },
        { "EmailDomains missing", e => e.EmailDomains = null, "AuthStack:Providers:acme:EmailDomains must list" },
        { "EmailDomains empty", e => e.EmailDomains = [], "AuthStack:Providers:acme:EmailDomains must list" },
        { "a domain with @", e => e.EmailDomains = ["@acme.com"], "EmailDomains entry '@acme.com' must be a domain" },
        { "a wildcard domain", e => e.EmailDomains = ["*.acme.com"], "EmailDomains entry '*.acme.com' must be a domain" },
        { "a transient NameID", e => e.NameIdFormat = "transient", "NameIdFormat is 'transient'" },
        { "signed requests without a key", e => e.SignRequests = true, "SignRequests is on, so AuthStack:Providers:acme:SpCertificate and" },
        { "an email trust SAML can't produce", e => e.EmailTrust = [EmailVerification.VerifiedClaim], "lists EmailTrust value 'VerifiedClaim', which it cannot produce" },
    };

    [Theory]
    [MemberData(nameof(Refusals))]
    public void Startup_refuses_an_entry_naming_the_setting(string what, Action<ProviderEntry> change, string message)
    {
        var entry = Entry();
        change(entry);

        var failures = Failures(entry);

        Assert.True(failures.Any(f => f.Contains(message, StringComparison.Ordinal)),
            $"{what}: expected a failure containing \"{message}\", got:\n{string.Join("\n", failures)}");
    }

    [Fact]
    public void Signed_requests_need_a_key_that_belongs_to_the_certificate()
    {
        using var one = SamlTestIdp.NewCertificate("CN=One");
        using var other = SamlTestIdp.NewCertificate("CN=Other");
        var entry = Entry();
        entry.SignRequests = true;
        entry.SpCertificate = one.ExportCertificatePem();
        entry.SpPrivateKey = System.Security.Cryptography.X509Certificates.RSACertificateExtensions
            .GetRSAPrivateKey(other)!.ExportPkcs8PrivateKeyPem();

        Assert.Contains(Failures(entry), f => f.Contains("SignRequests is on"));
    }

    [Fact]
    public void Startup_refuses_an_id_that_is_no_path_segment() =>
        Assert.Contains(Failures(Entry(), id: "Acme Corp"), f => f.Contains("needs an id of lower-case letters, digits and hyphens"));

    [Fact]
    public void A_saml_entry_named_microsoft_is_not_held_to_microsofts_rules() =>
        Assert.Empty(Failures(Entry(), id: "microsoft"));
}
