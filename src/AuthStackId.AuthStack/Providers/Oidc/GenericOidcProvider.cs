using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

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
            metadataAddress: RequireMetadataAddress(options.CurrentValue.Providers[providerId]),
            metadataClient: http.CreateClient($"authstack-{providerId}-metadata"),
            entry: options.CurrentValue.Providers[providerId],
            http: http,
            optionsMonitor: options,
            logger: logger)
    {
        _id = providerId;
    }

    public override string Name => _id;

    private static string RequireMetadataAddress(ProviderEntry entry) =>
        string.IsNullOrWhiteSpace(entry.MetadataAddress)
            ? throw new InvalidOperationException(
                "AuthStack generic OIDC provider has type 'oidc' but MetadataAddress is not set.")
            : entry.MetadataAddress;
}
