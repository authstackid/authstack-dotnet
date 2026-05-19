using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers.Oidc;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace AuthStackId.AuthStack.Providers.Microsoft;

public sealed class MicrosoftOAuthProvider : OidcProvider
{
    public override string Name => "microsoft";

    public MicrosoftOAuthProvider(
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> optionsMonitor,
        ILogger<MicrosoftOAuthProvider>? logger = null)
        : base(
            configManager: BuildMicrosoftConfigManager(optionsMonitor.CurrentValue.Providers["microsoft"], http.CreateClient("authstack-microsoft-metadata")),
            http: http,
            optionsMonitor: optionsMonitor,
            logger: logger)
    { }

    /// <summary>Microsoft requires response_mode=query for the authorization code flow.</summary>
    public override string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null) =>
        base.BuildAuthorizationUrl(redirectUri, state, oidcNonce, codeChallenge) + "&response_mode=query";

    /// <summary>Accepts both v2.0 (login.microsoftonline.com/{tenant}/v2.0) and v1.0
    /// (sts.windows.net/{tenantId}/) issuer formats for multi-tenant AAD compatibility.</summary>
    protected override bool ValidateIssuer(string issuer, OpenIdConnectConfiguration config) =>
        (issuer.StartsWith("https://login.microsoftonline.com/", StringComparison.OrdinalIgnoreCase) &&
         issuer.EndsWith("/v2.0", StringComparison.OrdinalIgnoreCase)) ||
        (issuer.StartsWith("https://sts.windows.net/", StringComparison.OrdinalIgnoreCase) &&
         issuer.EndsWith("/", StringComparison.OrdinalIgnoreCase));

    private static ConfigurationManager<OpenIdConnectConfiguration> BuildMicrosoftConfigManager(ProviderEntry entry, HttpClient client) =>
        new(entry.GetMetadataAddress(),
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(client))
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(entry.MetadataRefreshIntervalHours),
            RefreshInterval          = TimeSpan.FromHours(entry.MetadataCacheHours)
        };
}
