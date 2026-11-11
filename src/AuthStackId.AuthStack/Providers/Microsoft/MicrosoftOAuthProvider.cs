using System.IdentityModel.Tokens.Jwt;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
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

    /// <summary>The tenant id Microsoft uses for all personal accounts (MSA).</summary>
    /// <remarks>Fixed and documented by Microsoft, which advises apps to use the <c>tid</c> GUID to
    /// restrict which tenants may sign in.</remarks>
    private const string ConsumerTenantId = "9188040d-6c67-4c5b-b112-36a304b66dad";

    /// <summary>Tenant values that name an audience rather than one specific tenant.</summary>
    private static readonly string[] TenantAliases = ["common", "organizations", "consumers"];

    /// <summary>Accepts both v2.0 (login.microsoftonline.com/{tenant}/v2.0) and v1.0
    /// (sts.windows.net/{tenantId}/) issuer formats. When the provider is pinned to one named
    /// tenant, only that tenant's issuer is accepted.</summary>
    protected override bool ValidateIssuer(string issuer, OpenIdConnectConfiguration config)
    {
        if (!HasMicrosoftIssuerShape(issuer))
            return false;

        var named = NamedTenant();
        return named is null || issuer.Contains($"/{named}/", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Microsoft emits no <c>email_verified</c> claim for any account, so the base class rule would
    /// refuse every Microsoft user. These two checks stand in for it.
    /// </summary>
    /// <remarks>
    /// Order matters. <c>xms_edov</c> is the strongest proof and is checked first; the <c>tid</c>
    /// check then covers personal accounts, whose addresses Microsoft verifies at account creation
    /// and which cannot be pointed at an address the holder does not control. An organizational
    /// tenant proves nothing on its own — an administrator can set a user's <c>mail</c> to any
    /// address, including one in a domain the tenant does not own, which is the whole attack.
    /// </remarks>
    /// <exception cref="EmailVerificationException">Neither check passed.</exception>
    protected override EmailVerification VerifyEmail(JwtSecurityToken jwt)
    {
        var domainVerified = ClaimValue(jwt, "xms_edov");
        if (string.Equals(domainVerified, "true", StringComparison.OrdinalIgnoreCase))
            return EmailVerification.DomainOwnerVerified;

        var tenantId = ClaimValue(jwt, "tid");
        if (string.Equals(tenantId, ConsumerTenantId, StringComparison.OrdinalIgnoreCase))
            return EmailVerification.TenantRestricted;

        // Pinned to one named tenant: the proof is the relationship with its administrator.
        var named = NamedTenant();
        if (named is not null && string.Equals(tenantId, named, StringComparison.OrdinalIgnoreCase))
            return EmailVerification.TenantRestricted;

        throw new EmailVerificationException(
            Name,
            $"xms_edov was '{domainVerified ?? "absent"}' and tid '{tenantId ?? "absent"}' is " +
            "neither the consumer tenant nor a configured named tenant");
    }

    /// <summary>Microsoft's stable user id is <c>oid</c>, not <c>sub</c>.</summary>
    /// <remarks>
    /// <c>sub</c> is pairwise — unique per (user, application) — so re-registering the app would
    /// change it for every user at once and make every returning user look like a new identity.
    /// </remarks>
    protected override string ExtractSubject(JwtSecurityToken jwt) =>
        ClaimValue(jwt, "oid")
        ?? throw new InvalidOperationException($"id_token from '{Name}' is missing the oid claim.");

    /// <summary>The <c>email</c> claim, or the <c>preferred_username</c> when there is none.</summary>
    /// <remarks>
    /// Microsoft personal and federated accounts can come without <c>email</c>, and then
    /// <c>preferred_username</c> holds the UPN or address. The generic provider does not take this
    /// fallback (<see cref="OidcProvider.ExtractEmail"/>), because for another provider a username
    /// proves nothing about an address. Whether this one proves enough is decided by
    /// <see cref="VerifyEmail"/>, which runs on every token before this is read.
    /// </remarks>
    protected override string ExtractEmail(JwtSecurityToken jwt) =>
        ClaimValue(jwt, "email")
        ?? ClaimValue(jwt, "preferred_username")
        ?? throw new InvalidOperationException($"id_token from '{Name}' is missing email and preferred_username claims.");

    private static bool HasMicrosoftIssuerShape(string issuer) =>
        (issuer.StartsWith("https://login.microsoftonline.com/", StringComparison.OrdinalIgnoreCase) &&
         issuer.EndsWith("/v2.0", StringComparison.OrdinalIgnoreCase)) ||
        (issuer.StartsWith("https://sts.windows.net/", StringComparison.OrdinalIgnoreCase) &&
         issuer.EndsWith("/", StringComparison.OrdinalIgnoreCase));

    private static string? ClaimValue(JwtSecurityToken jwt, string type) =>
        jwt.Claims.FirstOrDefault(c => c.Type == type)?.Value;

    /// <summary>The specific tenant this provider is pinned to, or null when it serves an
    /// audience (<c>common</c>, <c>organizations</c>, <c>consumers</c>) rather than one tenant.</summary>
    private string? NamedTenant()
    {
        var tenant = GetEntry().Tenant;
        return string.IsNullOrWhiteSpace(tenant)
               || TenantAliases.Contains(tenant, StringComparer.OrdinalIgnoreCase)
            ? null
            : tenant;
    }

    private static ConfigurationManager<OpenIdConnectConfiguration> BuildMicrosoftConfigManager(ProviderEntry entry, HttpClient client) =>
        new(entry.GetMetadataAddress(),
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(client))
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(entry.MetadataRefreshIntervalHours),
            RefreshInterval          = TimeSpan.FromHours(entry.MetadataCacheHours)
        };
}
