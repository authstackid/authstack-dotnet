using Codesense.AuthStack.Configuration;

namespace Codesense.AuthStack.Providers.Microsoft;

public class MicrosoftProviderOptions : ProviderOptions
{
    /// <summary>
    /// Microsoft Entra ID tenant. 
    /// - "common": multi-tenant (users from any Microsoft tenant)
    /// - Your tenant ID: single-tenant
    /// - "organizations": multi-tenant excluding personal Microsoft accounts
    /// Defaults to "common".
    /// </summary>
    public string Tenant { get; set; } = "common";

    /// <summary>
    /// Metadata endpoint for OpenID Connect configuration.
    /// Defaults to: https://login.microsoftonline.com/{Tenant}/.well-known/openid-configuration
    /// </summary>
    public string? MetadataAddress { get; set; }

    /// <summary>
    /// Cache duration for OpenID Connect configuration metadata (hours).
    /// Defaults to 24 hours. This is the maximum time metadata can be cached before being forcefully expired.
    /// The actual refresh happens more frequently via MetadataRefreshIntervalHours.
    /// </summary>
    public int MetadataCacheHours { get; set; } = 24;

    /// <summary>
    /// Automatic refresh interval for cached metadata (hours).
    /// Defaults to 0.25 hours (15 minutes).
    /// Microsoft rotates signing keys frequently (sometimes multiple times per day).
    /// Shorter intervals reduce the window where a new token might have a key ID not yet in the cache.
    /// NOTE: Token validation includes a retry strategy that refreshes metadata on cache miss,
    /// so even if the interval is long, validation will still succeed for newly-rotated keys.
    /// </summary>
    public double MetadataRefreshIntervalHours { get; set; } = 0.25;

    /// <summary>
    /// Timeout for HTTP requests to metadata and token endpoints (seconds).
    /// Defaults to 60 seconds. Increase if your network is slow.
    /// If this timeout is too short and the initial metadata fetch fails, 
    /// subsequent token validations will fail until the cache expires (see MetadataCacheHours).
    /// </summary>
    public int HttpTimeoutSeconds { get; set; } = 60;

    /// <summary>
    /// Get the effective metadata address, using the configured value or constructing from tenant.
    /// </summary>
    public string GetMetadataAddress()
    {
        if (!string.IsNullOrWhiteSpace(MetadataAddress))
            return MetadataAddress;
        
        return $"https://login.microsoftonline.com/{Tenant}/v2.0/.well-known/openid-configuration";
    }

    /// <summary>
    /// Get the token endpoint URL based on tenant.
    /// </summary>
    public string GetTokenEndpoint()
    {
        return $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/token";
    }

    /// <summary>
    /// Get the authorization endpoint URL based on tenant.
    /// </summary>
    public string GetAuthorizationEndpoint()
    {
        return $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/authorize";
    }
}
