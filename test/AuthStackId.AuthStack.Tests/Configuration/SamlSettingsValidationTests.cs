using System.Security.Cryptography.X509Certificates;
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

    private static IReadOnlyList<string> Failures(ProviderEntry entry, string id = "acme", SamlOptions? app = null) =>
        Failures(new Dictionary<string, ProviderEntry> { [id] = entry }, app);

    private static IReadOnlyList<string> Failures(Dictionary<string, ProviderEntry> providers, SamlOptions? app = null)
    {
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            BackendUrl = "https://api.example.com",
            Providers = providers,
            Saml = app ?? new SamlOptions(),
        };
        var result = new AuthStackOptionsValidator().Validate(null, options);
        return result.Failures?.ToList() ?? [];
    }

    private static SamlOptions SigningApp(X509Certificate2 certificate) => new()
    {
        SpEntityId = SamlTestIdp.SpEntityId,
        SpCertificate = certificate.ExportCertificatePem(),
        SpPrivateKey = certificate.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem(),
    };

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

    [Theory]
    [InlineData("sso")]
    [InlineData("discover")]
    public void Startup_refuses_an_id_another_sign_in_option_or_route_has(string id) =>
        Assert.Contains(Failures(Entry(), id: id), f => f.Contains($"AuthStack SAML provider '{id}' can't have that id"));

    [Fact]
    public void An_entry_without_an_entity_id_takes_the_apps()
    {
        var entry = Entry();
        entry.SpEntityId = null;

        Assert.Empty(Failures(entry, app: new SamlOptions { SpEntityId = SamlTestIdp.SpEntityId }));
    }

    [Fact]
    public void An_entry_that_signs_requests_may_take_the_apps_certificate_and_key()
    {
        using var certificate = SamlTestIdp.NewCertificate("CN=Test app");
        var entry = Entry();
        entry.SignRequests = true;

        Assert.Empty(Failures(entry, app: SigningApp(certificate)));
    }

    [Fact]
    public void An_entry_that_sets_half_a_pair_is_held_to_its_own_and_not_the_apps()
    {
        using var certificate = SamlTestIdp.NewCertificate("CN=Test app");
        var entry = Entry();
        entry.SignRequests = true;
        entry.SpCertificate = certificate.ExportCertificatePem();

        Assert.Contains(Failures(entry, app: SigningApp(certificate)), f => f.Contains("SignRequests is on"));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Startup_refuses_half_of_the_apps_signing_pair(bool certificate, bool key)
    {
        using var pair = SamlTestIdp.NewCertificate("CN=Test app");
        var app = SigningApp(pair);
        if (!certificate) app.SpCertificate = null;
        if (!key) app.SpPrivateKey = null;

        Assert.Contains(Failures(Entry(), app: app), f => f.Contains("AuthStack:Saml:SpCertificate and AuthStack:Saml:SpPrivateKey must be set together"));
    }

    [Fact]
    public void Startup_refuses_two_entries_that_list_one_domain()
    {
        var other = Entry();
        other.EmailDomains = ["globex.com", "ACME.com."];

        var failures = Failures(new Dictionary<string, ProviderEntry> { ["acme"] = Entry(), ["globex"] = other });

        Assert.Contains(failures, f => f.Contains(
            "AuthStack:Providers:acme:EmailDomains and AuthStack:Providers:globex:EmailDomains both list 'acme.com'"));
    }
}
