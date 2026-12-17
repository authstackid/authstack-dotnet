using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Configuration;

public class ProviderEntry
{
    /// <summary>The largest <see cref="HttpTimeoutSeconds"/>: HttpClient takes a timeout of at most
    /// <see cref="int.MaxValue"/> milliseconds.</summary>
    public const int MaxHttpTimeoutSeconds = int.MaxValue / 1000;

    /// <summary>The <see cref="Type"/> of a SAML 2.0 identity provider.</summary>
    public const string SamlType = "saml";

    // Id is intentionally absent — the owning Dictionary<string, ProviderEntry> key is the id.
    // "oauth" for standard authorization-code + userinfo (GitHub)
    // "oidc" for discovery-based id_token validation (Google, Microsoft, Okta, etc.)
    // "saml" for a SAML 2.0 identity provider, configured with the Saml* fields below
    public string Type         { get; set; } = string.Empty;
    public string ClientId     { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;

    // OIDC-specific fields — ignored when Type is "oauth"
    // Defaults to "common" (multi-tenant AAD) when null; set to a tenant ID for single-tenant
    public string? Tenant                       { get; set; }
    // Explicit OIDC discovery URL; when null, constructed from Tenant for Microsoft
    public string? MetadataAddress              { get; set; }
    // Background refresh interval; 12 h is sufficient — Microsoft rotates keys on a weeks-long schedule.
    // For a SAML entry, how long the IdP's metadata is kept before it is fetched again.
    public double  MetadataRefreshIntervalHours { get; set; } = 12;
    // The timeout of each request to the provider, from 1 to MaxHttpTimeoutSeconds.
    public int     HttpTimeoutSeconds           { get; set; } = 60;
    // OAuth scopes sent in the authorization URL. Defaults to standard OIDC scopes.
    // Override for providers that require additional or non-standard scopes (e.g. Keycloak realms).
    public string  Scopes                       { get; set; } = "openid email profile";
    // When set, accepted as the valid issuer instead of the value in the discovery document.
    // Needed for providers (e.g. Facebook) whose issued id_token iss claim does not match their
    // discovery document issuer field.
    public string? IssuerOverride               { get; set; }

    /// <summary>Which verification bases this provider may use to prove an email address.</summary>
    /// <remarks>
    /// Null takes the provider's own default, which is the strictest basis it can produce.
    /// Microsoft is the exception: it has no safe default and must state one, because the safe
    /// choice depends on which population it is meant to serve. Startup validation refuses any
    /// value the named provider cannot actually produce, and sign-in refuses a basis outside the
    /// set — see <see cref="EmailTrustPolicy"/>. A provider the app registered itself has no
    /// default: it is held to a set only when its entry states one.
    /// </remarks>
    public EmailVerification[]? EmailTrust      { get; set; }

    // ── SAML 2.0, for Type "saml" ────────────────────────────────────────────

    /// <summary>The URI that names the app to the IdP. Required for a SAML entry. It must be exactly
    /// what the IdP's admin entered (Okta: Audience URI; Entra: Identifier), and is never derived
    /// from the backend's address. Several entries may share one: it names the app, not the IdP.</summary>
    public string? SpEntityId { get; set; }

    /// <summary>The IdP's metadata URL, from which its entity ID, sign-in URL and signing
    /// certificates are read. An https URL, or http on the machine itself. Either this or all of
    /// <see cref="IdpEntityId"/>, <see cref="SsoUrl"/> and <see cref="IdpCertificate"/>.</summary>
    public string? MetadataUrl { get; set; }

    /// <summary>The IdP's entity ID, its issuer, for an IdP set up without <see cref="MetadataUrl"/>.</summary>
    public string? IdpEntityId { get; set; }

    /// <summary>The IdP's sign-in URL for the HTTP-Redirect binding, for an IdP set up without
    /// <see cref="MetadataUrl"/>.</summary>
    public string? SsoUrl { get; set; }

    /// <summary>The IdP's signing certificate, PEM or base64 DER, for an IdP set up without
    /// <see cref="MetadataUrl"/>.</summary>
    public string? IdpCertificate { get; set; }

    /// <summary>The address domains this IdP may sign in, such as <c>acme.com</c>. Required for a SAML
    /// entry: an account is found by its address, so without them one company's IdP could sign in as
    /// another's people. A sign-in with an address outside them is refused.</summary>
    public string[]? EmailDomains { get; set; }

    /// <summary>The NameID format asked for in the AuthnRequest: <c>emailAddress</c> (the default)
    /// or <c>persistent</c>, whose address then comes from an attribute.</summary>
    public string NameIdFormat { get; set; } = "emailAddress";

    /// <summary>Signs the AuthnRequest with <see cref="SpCertificate"/> and <see cref="SpPrivateKey"/>.
    /// Off by default: Okta and Entra don't require signed requests.</summary>
    public bool SignRequests { get; set; }

    /// <summary>The app's signing certificate, PEM, for <see cref="SignRequests"/>. Listed in the SP
    /// metadata.</summary>
    public string? SpCertificate { get; set; }

    /// <summary>The private key of <see cref="SpCertificate"/>, PEM (PKCS#8 or PKCS#1). A secret.</summary>
    public string? SpPrivateKey { get; set; }

    /// <summary>Asks the IdP to prompt again even when the person has a session there.</summary>
    public bool ForceAuthn { get; set; }

    /// <summary>Whether this entry is a SAML 2.0 identity provider.</summary>
    public bool IsSaml => Type.Equals(SamlType, StringComparison.OrdinalIgnoreCase);

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(ClientId) && !string.IsNullOrWhiteSpace(ClientSecret);

    /// <summary>Returns the OIDC discovery URL. For Microsoft, constructs it from Tenant when
    /// MetadataAddress is not set. Generic OIDC providers must supply MetadataAddress explicitly.</summary>
    public string GetMetadataAddress()
    {
        if (!string.IsNullOrWhiteSpace(MetadataAddress))
            return MetadataAddress;
        var tenant = string.IsNullOrWhiteSpace(Tenant) ? "common" : Tenant;
        return $"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration";
    }
}
