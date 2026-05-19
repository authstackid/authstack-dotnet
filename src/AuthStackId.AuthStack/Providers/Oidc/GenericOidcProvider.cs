using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace AuthStackId.AuthStack.Providers.Oidc;

/// <summary>OIDC provider for any OIDC-compliant IdP (Okta, Auth0, Cognito, Keycloak, Ping, …).
/// Requires MetadataAddress in configuration. Issuer is validated as an exact match against the
/// discovery document value (no multi-tenant leniency — use IssuerOverride for mismatched iss claims).</summary>
public sealed class GenericOidcProvider : OidcProvider
{
    private readonly string _id;

    public GenericOidcProvider(
        string providerId,
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> options,
        ILogger<GenericOidcProvider>? logger = null)
        : base(
            configManager: BuildConfigManager(options.CurrentValue.Providers[providerId], http.CreateClient($"authstack-{providerId}-metadata")),
            http: http,
            optionsMonitor: options,
            logger: logger)
    {
        _id = providerId;
    }

    public override string Name => _id;

    private static ConfigurationManager<OpenIdConnectConfiguration> BuildConfigManager(ProviderEntry entry, HttpClient client)
    {
        if (string.IsNullOrWhiteSpace(entry.MetadataAddress))
            throw new InvalidOperationException(
                $"AuthStack generic OIDC provider has type 'oidc' but MetadataAddress is not set.");

        return new ConfigurationManager<OpenIdConnectConfiguration>(
            entry.MetadataAddress,
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(client))
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(entry.MetadataRefreshIntervalHours),
            RefreshInterval          = TimeSpan.FromHours(entry.MetadataCacheHours)
        };
    }
}
