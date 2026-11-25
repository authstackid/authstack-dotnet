using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Configuration;

public class ProviderEntry
{
    /// <summary>The largest <see cref="HttpTimeoutSeconds"/>: HttpClient takes a timeout of at most
    /// <see cref="int.MaxValue"/> milliseconds.</summary>
    public const int MaxHttpTimeoutSeconds = int.MaxValue / 1000;

    // Id is intentionally absent — the owning Dictionary<string, ProviderEntry> key is the id.
    // "oauth" for standard authorization-code + userinfo (GitHub)
    // "oidc" for discovery-based id_token validation (Google, Microsoft, Okta, etc.)
    public string Type         { get; set; } = string.Empty;
    public string ClientId     { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;

    // OIDC-specific fields — ignored when Type is "oauth"
    // Defaults to "common" (multi-tenant AAD) when null; set to a tenant ID for single-tenant
    public string? Tenant                       { get; set; }
    // Explicit OIDC discovery URL; when null, constructed from Tenant for Microsoft
    public string? MetadataAddress              { get; set; }
    // Background refresh interval; 12 h is sufficient — Microsoft rotates keys on a weeks-long schedule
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
    /// set — see <see cref="EmailTrustPolicy"/>.
    /// </remarks>
    public EmailVerification[]? EmailTrust      { get; set; }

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
