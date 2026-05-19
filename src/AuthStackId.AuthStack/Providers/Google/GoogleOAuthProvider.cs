using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers.Oidc;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace AuthStackId.AuthStack.Providers.Google;

public sealed class GoogleOAuthProvider : OidcProvider
{
    public override string Name => "google";

    public GoogleOAuthProvider(
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> options,
        ILogger<GoogleOAuthProvider>? logger = null)
        : base(
            configManager: BuildGoogleConfigManager(options.CurrentValue.Providers["google"], http.CreateClient("authstack-google-metadata")),
            http: http,
            optionsMonitor: options,
            logger: logger)
    { }

    /// <summary>Google requires access_type=offline to issue a refresh token.</summary>
    public override string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null) =>
        base.BuildAuthorizationUrl(redirectUri, state, oidcNonce, codeChallenge) + "&access_type=offline";

    private static ConfigurationManager<OpenIdConnectConfiguration> BuildGoogleConfigManager(ProviderEntry entry, HttpClient client) =>
        new("https://accounts.google.com/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(client))
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(entry.MetadataRefreshIntervalHours),
            RefreshInterval          = TimeSpan.FromHours(entry.MetadataCacheHours)
        };
}
