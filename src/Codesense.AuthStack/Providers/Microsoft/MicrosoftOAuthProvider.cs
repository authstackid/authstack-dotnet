using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Json;
using System.Text.Json;
using Codesense.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Codesense.AuthStack.Providers.Microsoft;

public class MicrosoftOAuthProvider : IAuthStackOAuthProvider
{
    private readonly IOptionsMonitor<AuthStackOptions> _optionsMonitor;
    private readonly ILogger<MicrosoftOAuthProvider>? _logger;
    private readonly IHttpClientFactory _http;
    private readonly ConfigurationManager<OpenIdConnectConfiguration> _configManager;

    public MicrosoftOAuthProvider(
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> optionsMonitor,
        ILogger<MicrosoftOAuthProvider>? logger = null)
    {
        _optionsMonitor = optionsMonitor;
        _logger = logger;
        _http = http;

        // Snapshot options once to build the JWKS ConfigurationManager — the cache must survive
        // across requests, so it lives on the singleton. Metadata address changes require a restart
        // (acceptable: this is a startup-time environment-level setting).
        var initialOpts = optionsMonitor.CurrentValue.Providers
            .First(p => p.Id.Equals("microsoft", StringComparison.OrdinalIgnoreCase));
        var metadataAddress = initialOpts.GetMetadataAddress();

        // Use the named HttpClient ("authstack-microsoft-metadata") so DI-registered handlers
        // (Polly retries, request logging) are applied — avoids the raw `new HttpClient` anti-pattern.
        // CreateClient is called once here because ConfigurationManager holds the retriever for
        // the singleton lifetime; the underlying handler pool is managed by IHttpClientFactory.
        _configManager = new ConfigurationManager<OpenIdConnectConfiguration>(
            metadataAddress,
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(http.CreateClient("authstack-microsoft-metadata"))
        )
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(initialOpts.MetadataRefreshIntervalHours),
            RefreshInterval = TimeSpan.FromHours(initialOpts.MetadataCacheHours)
        };

        _logger?.LogInformation(
            "Microsoft OAuth provider initialized. Metadata: {MetadataAddress}",
            metadataAddress);
    }

    public string Name => "microsoft";

    public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null)
    {
        // Read CurrentValue so config reloads (e.g. rotated client credentials) are picked up
        // without requiring a restart. The JWKS ConfigurationManager is still built once above.
        var opts = _optionsMonitor.CurrentValue.Providers
            .First(p => p.Id.Equals("microsoft", StringComparison.OrdinalIgnoreCase));
        var pairs = new List<KeyValuePair<string, string?>>
        {
            KeyValuePair.Create<string, string?>("client_id", opts.ClientId),
            KeyValuePair.Create<string, string?>("response_type", "code"),
            KeyValuePair.Create<string, string?>("redirect_uri", redirectUri),
            KeyValuePair.Create<string, string?>("scope", "openid email profile"),
            KeyValuePair.Create<string, string?>("state", state),
            KeyValuePair.Create<string, string?>("response_mode", "query")
        };
        // OIDC nonce prevents id_token replay: Microsoft embeds this value in the id_token
        // nonce claim and we verify it in ExchangeCodeAsync (OIDC core §3.1.2.1).
        if (oidcNonce is not null)
            pairs.Add(KeyValuePair.Create<string, string?>("nonce", oidcNonce));

        return opts.GetAuthorizationEndpoint() + QueryString.Create(pairs);
    }

    public async Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null)
    {
        var opts = _optionsMonitor.CurrentValue.Providers
            .First(p => p.Id.Equals("microsoft", StringComparison.OrdinalIgnoreCase));
        var client = _http.CreateClient();

        var tokenResponse = await client.PostAsync(
            opts.GetTokenEndpoint(),
            new FormUrlEncodedContent(
            [
                KeyValuePair.Create("code", code),
                KeyValuePair.Create("client_id", opts.ClientId),
                KeyValuePair.Create("client_secret", opts.ClientSecret),
                KeyValuePair.Create("redirect_uri", redirectUri),
                KeyValuePair.Create("grant_type", "authorization_code"),
                KeyValuePair.Create("scope", "openid email profile")
            ]));

        tokenResponse.EnsureSuccessStatusCode();
        var tokenJson = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>();
        var idToken = tokenJson.GetProperty("id_token").GetString()
            ?? throw new InvalidOperationException("Microsoft token response missing id_token.");

        try
        {
            var openIdConfig = await _configManager.GetConfigurationAsync(CancellationToken.None);

            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                IssuerValidator = (issuer, _, _) =>
                {
                    // Accept v2.0 (https://login.microsoftonline.com/{tenant}/v2.0)
                    // and v1.0 legacy (https://sts.windows.net/{tenantId}/) issuer formats
                    if ((issuer.StartsWith("https://login.microsoftonline.com/", StringComparison.OrdinalIgnoreCase) &&
                         issuer.EndsWith("/v2.0", StringComparison.OrdinalIgnoreCase)) ||
                        (issuer.StartsWith("https://sts.windows.net/", StringComparison.OrdinalIgnoreCase) &&
                         issuer.EndsWith("/", StringComparison.OrdinalIgnoreCase)))
                    {
                        return issuer;
                    }
                    throw new SecurityTokenInvalidIssuerException($"Invalid issuer: {issuer}");
                },
                ValidateAudience = true,
                ValidAudience = opts.ClientId,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromSeconds(60),
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = openIdConfig.SigningKeys,
                RequireSignedTokens = true
            };

            var handler = new JwtSecurityTokenHandler();
            handler.ValidateToken(idToken, validationParameters, out var validatedToken);

            if (validatedToken is not JwtSecurityToken jwt)
                throw new InvalidOperationException("Token validation did not return a valid JWT.");

            // Verify the OIDC nonce claim to prevent id_token replay: Microsoft embeds the nonce
            // value from the authorization request as-is in the id_token nonce claim.
            if (oidcNonce is not null)
            {
                var nonceClaim = jwt.Claims.FirstOrDefault(c => c.Type == "nonce")?.Value;
                if (nonceClaim is null)
                    throw new InvalidOperationException("Microsoft id_token is missing the nonce claim.");
                if (!string.Equals(nonceClaim, oidcNonce, StringComparison.Ordinal))
                    throw new InvalidOperationException("Microsoft id_token nonce claim does not match the expected value.");
            }

            var email = jwt.Claims.FirstOrDefault(c => c.Type == "email")?.Value
                ?? jwt.Claims.FirstOrDefault(c => c.Type == "preferred_username")?.Value
                ?? throw new InvalidOperationException("Microsoft id_token missing email claim.");

            var name = jwt.Claims.FirstOrDefault(c => c.Type == "name")?.Value ?? email;
            return new AuthStackUserInfo(email, name);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            _logger?.LogError(ex, "Network error fetching Microsoft OpenID configuration");
            throw new InvalidOperationException("Failed to fetch Microsoft OpenID configuration due to network error.", ex);
        }
        catch (SecurityTokenException ex)
        {
            _logger?.LogError(ex, "Microsoft id_token validation failed");
            throw new InvalidOperationException("Microsoft id_token validation failed.", ex);
        }
    }

    public Task RevokeTokenAsync(string refreshToken)
    {
        _logger?.LogInformation(
            "Microsoft token revocation called. Provider-side revocation requires storing Microsoft's refresh token separately.");
        return Task.CompletedTask;
    }
}
