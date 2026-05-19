namespace AuthStackId.AuthStack.Configuration;

public class ProviderEntry
{
    // Id is intentionally absent — the owning Dictionary<string, ProviderEntry> key is the id.
    // "oauth" for standard authorization-code + userinfo (Google, GitHub)
    // "oidc" for discovery-based id_token validation (Microsoft, Okta, etc.)
    public string Type         { get; set; } = string.Empty;
    public string ClientId     { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;

    // OIDC-specific fields — ignored when Type is "oauth"
    // Defaults to "common" (multi-tenant AAD) when null; set to a tenant ID for single-tenant
    public string? Tenant                       { get; set; }
    // Explicit OIDC discovery URL; when null, constructed from Tenant for Microsoft
    public string? MetadataAddress              { get; set; }
    public int     MetadataCacheHours           { get; set; } = 24;
    // Background refresh interval; 12 h is sufficient — Microsoft rotates keys on a weeks-long schedule
    public double  MetadataRefreshIntervalHours { get; set; } = 12;
    public int     HttpTimeoutSeconds           { get; set; } = 60;

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(ClientId) && !string.IsNullOrWhiteSpace(ClientSecret);

    public string GetMetadataAddress()
    {
        if (!string.IsNullOrWhiteSpace(MetadataAddress))
            return MetadataAddress;
        var tenant = string.IsNullOrWhiteSpace(Tenant) ? "common" : Tenant;
        return $"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration";
    }

    public string GetTokenEndpoint()
    {
        var tenant = string.IsNullOrWhiteSpace(Tenant) ? "common" : Tenant;
        return $"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token";
    }

    public string GetAuthorizationEndpoint()
    {
        var tenant = string.IsNullOrWhiteSpace(Tenant) ? "common" : Tenant;
        return $"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize";
    }
}
