using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers.Oidc;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Providers.Google;

public sealed class GoogleOAuthProvider : OidcProvider
{
    private const string MetadataAddress = "https://accounts.google.com/.well-known/openid-configuration";

    public override string Name => "google";

    public GoogleOAuthProvider(
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> options,
        ILogger<GoogleOAuthProvider>? logger = null)
        : base(
            metadataAddress: MetadataAddress,
            metadataClient: http.CreateClient("authstack-google-metadata"),
            entry: options.CurrentValue.Providers["google"],
            http: http,
            optionsMonitor: options,
            logger: logger)
    { }

    /// <summary>Google requires access_type=offline to issue a refresh token.</summary>
    public override string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null) =>
        base.BuildAuthorizationUrl(redirectUri, state, oidcNonce, codeChallenge) + "&access_type=offline";
}
