using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace AuthStackId.AuthStack.Providers.Oidc;

/// <summary>Abstract base for OIDC providers. Handles discovery, JWKS caching, JWT validation,
/// nonce verification, and PKCE. Subclasses supply the discovery URL and the name of the HTTP
/// client that makes every request to the provider, and override hooks for provider-specific
/// behaviour (issuer validation, claim extraction, auth URL extras).</summary>
public abstract class OidcProvider : IAuthStackOAuthProvider
{
    /// <summary>The shortest time between two fetches of the keys made because an id_token named a
    /// key the cached ones lack.</summary>
    /// <remarks>A provider that signs with a key it doesn't publish would otherwise cost a request to
    /// it on every sign-in. A fetch within this time is shared: its result serves every sign-in until
    /// the time is up.</remarks>
    private static readonly TimeSpan KeyFetchInterval = TimeSpan.FromMinutes(5);

    private readonly ConfigurationManager<OpenIdConnectConfiguration> _configManager;
    private readonly string _metadataAddress;
    private readonly IDocumentRetriever _metadataRetriever;
    private readonly IHttpClientFactory _http;
    private readonly string _httpClientName;
    private readonly IOptionsMonitor<AuthStackOptions> _optionsMonitor;
    private readonly ILogger? _logger;
    private readonly TimeProvider _time;
    private readonly Lock _keyFetchLock = new();
    private Task<OpenIdConnectConfiguration?>? _keyFetch;
    private DateTimeOffset _keyFetchStartedAt;

    /// <param name="metadataAddress">The provider's OpenID Connect discovery URL.</param>
    /// <param name="httpClientName">The name of the provider's HTTP client, which makes every
    /// request to it: the discovery document, the signing keys and the token request. Its
    /// registration sets the timeout, as <c>AddAuthStack</c> does for the built-in providers with
    /// <see cref="ProviderEntry.HttpTimeoutSeconds"/>.</param>
    /// <param name="entry">The provider's configuration, read once for the background refresh
    /// interval. Subclasses pass it because <see cref="Name"/> may not be set yet while this
    /// constructor runs.</param>
    /// <param name="http">Creates the provider's named client.</param>
    /// <param name="optionsMonitor">The live options, read on every sign-in for the provider's
    /// credentials.</param>
    /// <param name="logger">Optional logger.</param>
    protected OidcProvider(
        string metadataAddress,
        string httpClientName,
        ProviderEntry entry,
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> optionsMonitor,
        ILogger? logger = null)
        : this(metadataAddress, httpClientName, entry, http, optionsMonitor, logger, TimeProvider.System)
    { }

    /// <param name="time">The clock that times <see cref="KeyFetchInterval"/>; tests move it by hand.</param>
    private protected OidcProvider(
        string metadataAddress,
        string httpClientName,
        ProviderEntry entry,
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> optionsMonitor,
        ILogger? logger,
        TimeProvider time)
    {
        _metadataAddress   = metadataAddress;
        _metadataRetriever = new HttpDocumentRetriever(http.CreateClient(httpClientName));
        // RefreshInterval keeps the library's default of 5 minutes, the least time between two
        // requested refreshes, so RequestRefresh after an unknown key takes effect.
        _configManager = new ConfigurationManager<OpenIdConnectConfiguration>(
            metadataAddress, new OpenIdConnectConfigurationRetriever(), _metadataRetriever)
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(entry.MetadataRefreshIntervalHours)
        };
        _http           = http;
        _httpClientName = httpClientName;
        _optionsMonitor = optionsMonitor;
        _logger         = logger;
        _time           = time;
    }

    public abstract string Name { get; }

    /// <summary>Returns the current provider entry from the options monitor, picking up
    /// credential rotations (ClientId, ClientSecret) without requiring a restart.</summary>
    protected ProviderEntry GetEntry() => _optionsMonitor.CurrentValue.Providers[Name];

    // ── Authorization URL ─────────────────────────────────────────────────────

    /// <summary>Builds the authorization URL from the OIDC discovery document.
    /// The ConfigurationManager returns cached config on subsequent calls; only blocks on the
    /// first fetch. Safe in ASP.NET Core: the thread pool has no SynchronizationContext.</summary>
    public virtual string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null)
    {
        var config = _configManager.GetConfigurationAsync(CancellationToken.None).GetAwaiter().GetResult();
        var entry  = GetEntry();

        var pairs = new List<KeyValuePair<string, string?>>
        {
            KeyValuePair.Create<string, string?>("client_id",     entry.ClientId),
            KeyValuePair.Create<string, string?>("response_type", "code"),
            KeyValuePair.Create<string, string?>("redirect_uri",  redirectUri),
            KeyValuePair.Create<string, string?>("scope",         entry.Scopes),
            KeyValuePair.Create<string, string?>("state",         state)
        };
        if (oidcNonce is not null)
            pairs.Add(KeyValuePair.Create<string, string?>("nonce", oidcNonce));
        if (codeChallenge is not null)
        {
            pairs.Add(KeyValuePair.Create<string, string?>("code_challenge",        codeChallenge));
            pairs.Add(KeyValuePair.Create<string, string?>("code_challenge_method", "S256"));
        }
        return config.AuthorizationEndpoint + QueryString.Create(pairs);
    }

    // ── Code Exchange ─────────────────────────────────────────────────────────

    public async Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null, string? codeVerifier = null)
    {
        var entry  = GetEntry();
        var config = await _configManager.GetConfigurationAsync(CancellationToken.None).ConfigureAwait(false);

        var formParams = new List<KeyValuePair<string, string>>
        {
            KeyValuePair.Create("code",          code),
            KeyValuePair.Create("client_id",     entry.ClientId),
            KeyValuePair.Create("client_secret", GetClientSecret()),
            KeyValuePair.Create("redirect_uri",  redirectUri),
            KeyValuePair.Create("grant_type",    "authorization_code")
        };
        if (codeVerifier is not null)
            formParams.Add(KeyValuePair.Create("code_verifier", codeVerifier));

        var client        = _http.CreateClient(_httpClientName);
        var tokenResponse = await client.PostAsync(config.TokenEndpoint, new FormUrlEncodedContent(formParams)).ConfigureAwait(false);

        if (!tokenResponse.IsSuccessStatusCode)
        {
            var body = await tokenResponse.Content.ReadAsStringAsync().ConfigureAwait(false);
            throw new HttpRequestException(
                $"OIDC token exchange failed for '{Name}' ({(int)tokenResponse.StatusCode}): {body}",
                inner: null,
                statusCode: tokenResponse.StatusCode);
        }

        var tokenJson = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>().ConfigureAwait(false);
        var idToken   = tokenJson.GetProperty("id_token").GetString()
            ?? throw new InvalidOperationException($"OIDC token response from '{Name}' is missing id_token.");

        JwtSecurityToken jwt;
        try
        {
            jwt = ValidateIdToken(idToken, entry, config);
        }
        catch (SecurityTokenSignatureKeyNotFoundException unknownKey)
        {
            jwt = await ValidateWithFetchedKeysAsync(idToken, entry, unknownKey).ConfigureAwait(false);
        }
        catch (SecurityTokenException ex)
        {
            throw ValidationFailed(ex);
        }

        if (oidcNonce is not null)
        {
            var nonceClaim = jwt.Claims.FirstOrDefault(c => c.Type == "nonce")?.Value;
            if (nonceClaim is null)
                throw new InvalidOperationException($"id_token from '{Name}' is missing the nonce claim.");
            if (!string.Equals(nonceClaim, oidcNonce, StringComparison.Ordinal))
                throw new InvalidOperationException($"id_token nonce from '{Name}' does not match the expected value.");
        }

        var verifiedBy = VerifyEmail(jwt);
        var subject    = ExtractSubject(jwt);
        var email      = ExtractEmail(jwt);
        var name       = ExtractName(jwt, email);
        return new AuthStackUserInfo(email, name, verifiedBy, subject);
    }

    public virtual Task RevokeTokenAsync(string refreshToken)
    {
        _logger?.LogInformation(
            "Token revocation not implemented for OIDC provider '{Provider}'. " +
            "Provider-side revocation requires storing the provider's refresh token separately.",
            Name);
        return Task.CompletedTask;
    }

    // ── Overridable hooks ─────────────────────────────────────────────────────

    /// <summary>Validates the id_token issuer. Default: exact match against IssuerOverride (if set)
    /// or the discovered config.Issuer. Microsoft overrides this for multi-tenant patterns.</summary>
    protected virtual bool ValidateIssuer(string issuer, OpenIdConnectConfiguration config)
    {
        var expected = !string.IsNullOrWhiteSpace(GetEntry().IssuerOverride)
            ? GetEntry().IssuerOverride!
            : config.Issuer;
        return string.Equals(issuer, expected, StringComparison.Ordinal);
    }

    /// <summary>Proves the id_token's email address is verified, or throws. Default: the
    /// <c>email_verified</c> claim must be present and true.</summary>
    /// <remarks>
    /// Fail-closed by design. An absent claim is a refusal, not an implicit yes — treating absence
    /// as trust is what let a provider that never sends the claim assert any address it liked.
    /// Microsoft overrides this, because it sends no such claim for any account.
    /// </remarks>
    /// <exception cref="EmailVerificationException">The provider did not prove the address.</exception>
    protected virtual EmailVerification VerifyEmail(JwtSecurityToken jwt)
    {
        var emailVerified = jwt.Claims.FirstOrDefault(c => c.Type == "email_verified")?.Value;
        if (!string.Equals(emailVerified, "true", StringComparison.OrdinalIgnoreCase))
            throw new EmailVerificationException(Name, $"email_verified was '{emailVerified ?? "absent"}'");

        return EmailVerification.VerifiedClaim;
    }

    /// <summary>The provider's own stable user id, recorded as evidence against address recycling.
    /// Default: the <c>sub</c> claim. Microsoft overrides it with <c>oid</c>.</summary>
    protected virtual string ExtractSubject(JwtSecurityToken jwt) =>
        jwt.Claims.FirstOrDefault(c => c.Type == "sub")?.Value
        ?? throw new InvalidOperationException($"id_token from '{Name}' is missing the sub claim.");

    /// <summary>Extracts the user email from the id_token: the <c>email</c> claim, and nothing else.</summary>
    /// <remarks>
    /// <c>email_verified</c> vouches for <c>email</c>. A username is not an address the provider
    /// checked, and some providers let people choose theirs, so a generic provider never takes one for
    /// an email. Microsoft overrides this: it sends no <c>email</c> for some accounts, and its
    /// <c>preferred_username</c> is the sign-in name of an account in a tenant or on a personal account
    /// it verified.
    /// </remarks>
    protected virtual string ExtractEmail(JwtSecurityToken jwt) =>
        jwt.Claims.FirstOrDefault(c => c.Type == "email")?.Value
        ?? throw new InvalidOperationException($"id_token from '{Name}' is missing the email claim.");

    /// <summary>Extracts the display name from the id_token.
    /// Fallback order: name → given_name + family_name → preferred_username → email.</summary>
    protected virtual string ExtractName(JwtSecurityToken jwt, string email)
    {
        var name = jwt.Claims.FirstOrDefault(c => c.Type == "name")?.Value;
        if (name is not null) return name;

        var given  = jwt.Claims.FirstOrDefault(c => c.Type == "given_name")?.Value;
        var family = jwt.Claims.FirstOrDefault(c => c.Type == "family_name")?.Value;
        if (given is not null || family is not null)
            return $"{given} {family}".Trim();

        return jwt.Claims.FirstOrDefault(c => c.Type == "preferred_username")?.Value ?? email;
    }

    /// <summary>Returns the client secret to use in the token request.
    /// Apple Sign In would override this to return a signed JWT instead of a static string.</summary>
    protected virtual string GetClientSecret() => GetEntry().ClientSecret;

    // ── Signing keys ──────────────────────────────────────────────────────────

    /// <exception cref="SecurityTokenException">The id_token fails validation against
    /// <paramref name="config"/>.</exception>
    private JwtSecurityToken ValidateIdToken(string idToken, ProviderEntry entry, OpenIdConnectConfiguration config)
    {
        var validationParams = new TokenValidationParameters
        {
            ValidateIssuer           = true,
            IssuerValidator          = (issuer, _, _) =>
            {
                if (!ValidateIssuer(issuer, config))
                    throw new SecurityTokenInvalidIssuerException($"Invalid issuer '{issuer}' for provider '{Name}'.");
                return issuer;
            },
            ValidateAudience         = true,
            ValidAudience            = entry.ClientId,
            ValidateLifetime         = true,
            ClockSkew                = TimeSpan.FromSeconds(60),
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys        = config.SigningKeys,
            RequireSignedTokens      = true
        };

        new JwtSecurityTokenHandler().ValidateToken(idToken, validationParams, out var validated);
        return validated as JwtSecurityToken
            ?? throw new InvalidOperationException($"Token validation for '{Name}' did not return a JwtSecurityToken.");
    }

    /// <summary>Validates an id_token that names a key the cached configuration lacks, against the
    /// provider's configuration fetched again.</summary>
    /// <remarks>
    /// A provider can roll its keys without notice. The manager's cache learns of it only at its
    /// background refresh, and <see cref="ConfigurationManager{T}.RequestRefresh"/> starts a fetch
    /// in the background and returns at once: the call after it still answers with the old keys.
    /// So the keys are fetched here, and the manager is asked to catch up as well.
    /// </remarks>
    private async Task<JwtSecurityToken> ValidateWithFetchedKeysAsync(
        string idToken, ProviderEntry entry, SecurityTokenSignatureKeyNotFoundException unknownKey)
    {
        var fetched = await FetchKeysAsync().ConfigureAwait(false);
        if (fetched is null)
            throw ValidationFailed(unknownKey);

        try
        {
            return ValidateIdToken(idToken, entry, fetched);
        }
        catch (SecurityTokenException ex)
        {
            throw ValidationFailed(ex);
        }
    }

    /// <summary>The configuration fetched for an unknown key: the fetch started in the last
    /// <see cref="KeyFetchInterval"/>, finished or still running, or else a new one. Its result is
    /// null when that fetch failed.</summary>
    private Task<OpenIdConnectConfiguration?> FetchKeysAsync()
    {
        lock (_keyFetchLock)
        {
            var now = _time.GetUtcNow();
            if (_keyFetch is null || now - _keyFetchStartedAt >= KeyFetchInterval)
            {
                _keyFetchStartedAt = now;
                _keyFetch          = Task.Run(FetchConfigurationAsync);
                _configManager.RequestRefresh();
            }
            return _keyFetch;
        }
    }

    private async Task<OpenIdConnectConfiguration?> FetchConfigurationAsync()
    {
        _logger?.LogInformation(
            "An id_token from provider {Provider} names a signing key the cached keys lack; fetching the keys again",
            Name);
        try
        {
            return await OpenIdConnectConfigurationRetriever
                .GetAsync(_metadataAddress, _metadataRetriever, CancellationToken.None)
                .ConfigureAwait(false);
        }
        // IOException: the request failed or the provider answered with an error status.
        // JsonException: the discovery document isn't JSON.
        // ArgumentException: the keys aren't a key set, or the keys URL isn't HTTPS.
        catch (Exception ex) when (ex is IOException or JsonException or ArgumentException)
        {
            _logger?.LogWarning(ex, "Fetching the signing keys again failed for provider {Provider}", Name);
            return null;
        }
    }

    private InvalidOperationException ValidationFailed(SecurityTokenException ex)
    {
        _logger?.LogError(ex, "OIDC id_token validation failed for provider {Provider}", Name);
        return new InvalidOperationException($"OIDC id_token validation failed for provider '{Name}'.", ex);
    }
}
