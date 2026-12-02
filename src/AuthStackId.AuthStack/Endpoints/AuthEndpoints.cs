using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Licensing;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Saml;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Maps AuthStack's routes onto the app. Each sign-in method's routes are in a file of their
/// own: <see cref="OAuthEndpoints"/>, <see cref="SamlEndpoints"/>, <see cref="ExchangeEndpoints"/>, <see cref="SessionEndpoints"/>,
/// <see cref="MagicLinkEndpoints"/>, <see cref="PasskeyEndpoints"/> and <see cref="AdminEndpoints"/>.</summary>
public static class AuthEndpoints
{
    /// <summary>Maps every route AuthStack serves under <paramref name="prefix"/>; the routes of a
    /// sign-in method that isn't configured are left out.</summary>
    /// <param name="app">The app's route builder.</param>
    /// <param name="prefix">The path the routes sit under, <c>authstack</c> unless the app chose another.</param>
    /// <returns><paramref name="app"/>, for chaining.</returns>
    public static IEndpointRouteBuilder MapOAuthRoutes(
        this IEndpointRouteBuilder app,
        string prefix = "authstack")
    {
        var group = app.MapGroup(prefix);

        // Every response of every route below, errors and redirects included, carries X-AuthStack.
        // Resolving the license here is what checks the key, so a bad one is in the log at startup.
        app.ServiceProvider.GetRequiredService<LicenseHeaderRoutes>().Add(prefix);
        group.WithLicenseHeader(app.ServiceProvider.GetRequiredService<AuthStackLicense>());

        // OAuth sub-group isolates provider-redirected routes from flow-agnostic routes
        // (exchange, register, refresh, logout) so SAML and magic-link can sit alongside without overlap.
        var oauth = group.MapGroup("oauth");

        // Resolved now so a SAML IdP certificate close to its expiry is in the log at startup.
        app.ServiceProvider.GetRequiredService<SamlProviders>();

        // GET /providers — public; used by the authstack CLI and optionally by authstack-ui in dev mode.
        group.MapGet("providers", async (
            IEnumerable<IAuthStackOAuthProvider> registered,
            SamlProviders saml,
            IOptions<AuthStackOptions> options,
            IOptions<MagicLinkOptions> magicLink,
            IOptions<PasskeyOptions> passkeys,
            HttpContext context) =>
        {
            // The providers /oauth/login can reach, which is the registered ones: a configured entry
            // that nothing registered (an id the library doesn't know, a type it can't build) has no
            // sign-in behind it, and a provider the app registered itself has no entry at all. The type
            // in lower case, as the contract lists it: configuration is read without regard to case, so
            // "OIDC" there is a working provider and must not go out as "OIDC". A provider with no entry
            // says nothing of its protocol, and speaks OAuth 2.0 at least.
            var configured = registered
                .Select(provider => new
                {
                    id = provider.Name,
                    type = options.Value.Providers.TryGetValue(provider.Name, out var entry) && entry.Type.Length > 0
                        ? entry.Type.ToLowerInvariant()
                        : "oauth"
                });

            var samlProviders = await saml.ListAsync(context.RequestAborted);
            configured = configured.Concat(samlProviders
                .Select(provider => new { id = provider.Id, type = ProviderEntry.SamlType }));

            // Sign-in by address: one option for every SAML provider, whose domain picks the provider.
            if (samlProviders.Count > 0)
                configured = configured.Append(new { id = SamlEndpoints.SsoId, type = SamlEndpoints.SsoId });

            if (magicLink.Value.IsConfigured)
                configured = configured.Append(new { id = MagicLinkEndpoints.ProviderName, type = MagicLinkEndpoints.ProviderName });

            if (passkeys.Value.IsConfigured)
                configured = configured.Append(new { id = PasskeyEndpoints.ProviderName, type = PasskeyEndpoints.ProviderName });

            return ContractResults.Ok(configured);
        });

        OAuthEndpoints.MapOAuthRoutes(oauth, prefix, app.ServiceProvider);
        // Mapped whatever is configured: a SAML provider is found per request (SamlProviders).
        SamlEndpoints.MapSamlRoutes(group.MapGroup("saml"), prefix);
        SessionEndpoints.MapSessionRoutes(group, prefix);

        // Magic-link routes — only registered when the provider is configured (FromAddress set).
        var magicLinkOpts = app.ServiceProvider.GetRequiredService<IOptions<MagicLinkOptions>>();
        if (magicLinkOpts.Value.IsConfigured)
            MagicLinkEndpoints.MapMagicLinkRoutes(group, prefix);

        // Passkey routes — only registered when a relying party is configured.
        var passkeyOpts = app.ServiceProvider.GetRequiredService<IOptions<PasskeyOptions>>();
        if (passkeyOpts.Value.IsConfigured)
            PasskeyEndpoints.MapPasskeyRoutes(group, prefix);

        // Admin area — only mapped when AddAdmin() was called with AllowAccess configured.
        AdminEndpoints.AddAdminRoutes(group, prefix, app.ServiceProvider);

        ExchangeEndpoints.MapExchangeRoutes(group, prefix);

        return app;
    }
}
