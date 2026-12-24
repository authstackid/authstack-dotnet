using System.Globalization;
using Amazon.DynamoDBv2;
using Amazon.Runtime;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Email.Senders;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Licensing;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Providers.GitHub;
using AuthStackId.AuthStack.Providers.Google;
using AuthStackId.AuthStack.Providers.Microsoft;
using AuthStackId.AuthStack.Providers.Oidc;
using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Storage.InMemory;
using Fido2NetLib;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Extensions;

public static class ServiceCollectionExtensions
{
    /// <summary>Registers AuthStack services. Chain .AddDynamoStores() or .AddInMemoryStores()
    /// to complete the setup.</summary>
    public static AuthStackBuilder AddAuthStack(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.Configure<AuthStackOptions>(configuration.GetSection(AuthStackOptions.SectionName));

        // AuthStack adds its routes to these two as they are, so a trailing slash would give
        // https://api.example.com//authstack/oauth/callback, which no provider's registered redirect
        // URI matches. Trimmed before validation and before anything reads the options.
        services.PostConfigure<AuthStackOptions>(options =>
        {
            options.BackendUrl = TrimBaseUrl(options.BackendUrl);
            options.FrontendUrl = TrimBaseUrl(options.FrontendUrl);
            foreach (var site in options.Sites)
            {
                site.BackendUrl = TrimBaseUrl(site.BackendUrl);
                site.FrontendUrl = TrimBaseUrl(site.FrontendUrl);
            }
        });

        // Fail fast at startup if required options are missing or insecure.
        services.AddSingleton<IValidateOptions<AuthStackOptions>, AuthStackOptionsValidator>();
        services.AddSingleton<IValidateOptions<AuthStackOptions>, BackendUrlValidator>();
        services.AddOptions<AuthStackOptions>().ValidateOnStart();

        // The license key is checked once, when the routes are mapped, and the answer is what the
        // X-AuthStack header says. TryAdd for the clock, the keys and the release date, so a test can
        // bring its own.
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(_ => TrustedLicenseKeys.FromAssembly());
        services.TryAddSingleton(_ => ReleaseDate.FromAssembly());
        services.AddSingleton<AuthStackLicense>();
        services.AddSingleton<LicenseHeaderRoutes>();
        // In front of the app's own middleware, so the header and its CORS exposure are written last.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IStartupFilter, LicenseHeaderStartupFilter>());

        services.AddScoped<IAuthService, AuthService>();
        services.AddScoped<IAuthStackUserAdmin, AuthStackUserAdmin>();
        services.AddScoped<SignInService>();
        services.AddHttpClient();

        // Backs UseAuthStackLockGate()'s per-request cache — registered unconditionally since it's
        // cheap and the gate is opt-in at the app's own discretion, not at registration time.
        services.AddMemoryCache();

        // Eagerly bind options to determine which providers are configured.
        // Each configured provider is registered as IAuthStackOAuthProvider so DI collects
        // them all into IEnumerable<IAuthStackOAuthProvider> — test providers can be added
        // via services.AddScoped<IAuthStackOAuthProvider, MyTestProvider>().
        var opts = new AuthStackOptions();
        configuration.GetSection(AuthStackOptions.SectionName).Bind(opts);

        // Every SAML lookup goes through this one registry, which reads the SAML entries itself, and with the
        // admin area the providers added there. A settings entry under a stored provider's id stops startup.
        services.AddSingleton<SamlProviders>();
        services.AddSingleton<SamlProviderChecks>();
        services.AddHostedService<SamlProviderStartupCheck>();
        foreach (var (id, entry) in opts.Providers.Where(kvp => kvp.Value.IsSaml))
            AddProviderHttpClient(services, id, entry); // fetches the IdP's metadata
        // The providers added in the admin area come later, so they share one client, and each request ends
        // at its own provider's timeout (SamlProvider).
        services.AddHttpClient(ProviderHttpClient.StoredSaml, client => client.Timeout = Timeout.InfiniteTimeSpan);

        foreach (var (id, entry) in opts.Providers.Where(kvp => kvp.Value.IsConfigured && !kvp.Value.IsSaml))
        {
            switch (id.ToLowerInvariant())
            {
                case "google":
                    AddProviderHttpClient(services, "google", entry);
                    // Singleton so the ConfigurationManager<OpenIdConnectConfiguration> (and its JWKS cache)
                    // survives across requests.
                    services.AddSingleton<IAuthStackOAuthProvider, GoogleOAuthProvider>();
                    break;

                case "github":
                    AddProviderHttpClient(services, "github", entry);
                    services.AddScoped<IAuthStackOAuthProvider, GitHubOAuthProvider>();
                    break;

                case "microsoft":
                    AddProviderHttpClient(services, "microsoft", entry);
                    services.AddSingleton<IAuthStackOAuthProvider, MicrosoftOAuthProvider>();
                    break;

                default:
                    if (!entry.Type.Equals("oidc", StringComparison.OrdinalIgnoreCase))
                        break; // Nothing to build: UnservedProviderStartupCheck refuses it, unless the app has its own

                    if (string.IsNullOrWhiteSpace(entry.MetadataAddress))
                        throw new InvalidOperationException(
                            $"AuthStack provider '{id}' has type 'oidc' but MetadataAddress is not set.");

                    AddProviderHttpClient(services, id, entry);

                    // Capture id for the lambda — loop variable would be captured by reference.
                    var capturedId = id;
                    services.AddSingleton<IAuthStackOAuthProvider>(sp =>
                        ActivatorUtilities.CreateInstance<GenericOidcProvider>(sp, capturedId));
                    break;
            }
        }

        services.AddHostedService<UnservedProviderStartupCheck>();

        // Default no-op hooks — overridden by WithHooks<T>()
        services.AddScoped<IAuthStackHooks, NullAuthStackHooks>();

        // Default no-op stats — overridden by AddDynamoStores/AddInMemoryStores/AddAllStoresEfCore.
        // TryAdd so a store extension called before AddAuthStack (there is no such ordering today,
        // but nothing enforces one) still wins over this default.
        services.TryAddSingleton<IAuthStackStatsStore, NoOpStatsStore>();

        // Default no-op audit log — same reasoning as the stats default above.
        services.TryAddSingleton<IAuthStackAuditStore, NoOpAuditStore>();

        // Default no-op record of SAML attempts — a custom store set may have none. What the SAML routes
        // write goes through SamlAttemptRecord, which writes only with the admin area on and a store other than
        // this one.
        services.TryAddSingleton<IAuthStackSamlAttemptStore, NoOpSamlAttemptStore>();
        services.AddSingleton<SamlAttemptRecord>();

        // Magic link — only registered when the provider entry is present and FromAddress is set.
        var magicLinkSection = configuration.GetSection($"{AuthStackOptions.SectionName}:Providers:magic-link");
        var magicLinkOpts    = new MagicLinkOptions();
        magicLinkSection.Bind(magicLinkOpts);

        if (magicLinkOpts.IsConfigured)
        {
            services.Configure<MagicLinkOptions>(magicLinkSection);
            services.AddSingleton<IValidateOptions<MagicLinkOptions>, MagicLinkOptionsValidator>();
            services.AddOptions<MagicLinkOptions>().ValidateOnStart();

            // Built-in default template — replaced when the app calls UseMagicLinkTemplate().
            services.AddSingleton<IMagicLinkEmailTemplate, DefaultMagicLinkEmailTemplate>();

            // How long the email takes to build and send, which a locked address waits instead of
            // getting one.
            services.AddSingleton<EmailSendTimes>();

            switch (magicLinkOpts.Sender.Type.ToLowerInvariant())
            {
                case "smtp":
                    if (string.IsNullOrWhiteSpace(magicLinkOpts.Sender.Host))
                        throw new InvalidOperationException(
                            "Magic-link SMTP sender requires AuthStack:Providers:magic-link:Sender:Host.");
                    // Scoped rather than Singleton — SmtpClient is not thread-safe.
                    services.AddScoped<IEmailSender, SmtpEmailSender>();
                    break;
                case "ses":
                    if (string.IsNullOrWhiteSpace(magicLinkOpts.Sender.Region))
                        throw new InvalidOperationException(
                            "Magic-link SES sender requires AuthStack:Providers:magic-link:Sender:Region.");
                    services.AddScoped<IEmailSender, SesEmailSender>();
                    break;
                default:
                    throw new InvalidOperationException(
                        $"Unknown magic-link sender type '{magicLinkOpts.Sender.Type}'. " +
                        "Expected 'smtp' or 'ses'. For other transports, register a custom IEmailSender.");
            }
        }

        // Passkeys — only registered when the provider entry names a relying party.
        var passkeySection = configuration.GetSection($"{AuthStackOptions.SectionName}:Providers:passkey");
        var passkeyOpts    = new PasskeyOptions();
        passkeySection.Bind(passkeyOpts);

        if (passkeyOpts.IsConfigured)
        {
            services.Configure<PasskeyOptions>(passkeySection);
            // The browser works with a host in its ASCII form, in the RP ID it checks against the
            // page and hashes for the authenticator, so Fido2, the ceremony options and the PRF salt
            // all take it in that form, however the configuration writes it.
            services.PostConfigure<PasskeyOptions>(options => options.RelyingPartyId = AsciiDomain(options.RelyingPartyId));
            services.AddSingleton<IValidateOptions<PasskeyOptions>, PasskeyOptionsValidator>();
            services.AddOptions<PasskeyOptions>().ValidateOnStart();

            services.AddSingleton(sp =>
            {
                var passkeys = sp.GetRequiredService<IOptions<PasskeyOptions>>().Value;
                var auth     = sp.GetRequiredService<IOptions<AuthStackOptions>>().Value;
                return new Fido2Configuration
                {
                    RPID    = passkeys.RelyingPartyId,
                    RPName  = passkeys.RelyingPartyName,
                    Origins = passkeys.ResolveOrigins(auth),
                    Timeout = (uint)TimeSpan.FromMinutes(passkeys.ChallengeTtlMinutes).TotalMilliseconds,
                };
            });
            // No metadata service: AuthStack asks for attestation "none", so there is no
            // authenticator model to check against FIDO's metadata.
            services.AddSingleton<IFido2>(sp => new Fido2(sp.GetRequiredService<Fido2Configuration>()));
        }

        return new AuthStackBuilder(services);
    }

    /// <summary>Adds DynamoDB-backed storage. Configures table prefix from the provided action.
    /// DynamoDB stores are registered as singletons because they are stateless wrappers around
    /// the DynamoDB client — consistent with InMemory stores and independent of the request scope.</summary>
    public static AuthStackBuilder AddDynamoStores(
        this AuthStackBuilder builder,
        Action<DynamoOptions> configure)
    {
        builder.Services.Configure(configure);

        // Register the DynamoDB client using a factory so ServiceUrl (DynamoDB Local) is respected.
        // Credentials resolve via the standard chain: env vars → ~/.aws/credentials → IAM role.
        builder.Services.AddSingleton<IAmazonDynamoDB>(sp =>
        {
            var dynOpts = sp.GetRequiredService<IOptions<DynamoOptions>>().Value;
            if (!string.IsNullOrEmpty(dynOpts.ServiceUrl))
            {
                // DynamoDB Local — use dummy credentials since the local instance doesn't validate them.
                var config = new AmazonDynamoDBConfig { ServiceURL = dynOpts.ServiceUrl };
                return new AmazonDynamoDBClient(new BasicAWSCredentials("local", "local"), config);
            }
            return new AmazonDynamoDBClient();
        });

        builder.Services.AddSingleton<DynamoAuthDb>();
        builder.Services.AddSingleton<IAuthStackUserStore, DynamoUserStore>();
        builder.Services.AddSingleton<IAuthStackUserQuery, DynamoUserStore>();
        builder.Services.AddSingleton<IAuthStackUserReindex, DynamoUserStore>();
        builder.Services.AddSingleton<IAuthStackSessionStore, DynamoSessionStore>();
        builder.Services.AddSingleton<IAuthStackSessionQuery, DynamoSessionStore>();
        // IAuthStackStateStore is required for both the web nonce-exchange flow and the extension flow
        builder.Services.AddSingleton<IAuthStackStateStore, DynamoStateStore>();
        builder.Services.AddSingleton<IAuthStackMagicLinkStore, DynamoMagicLinkStore>();
        builder.Services.AddSingleton<IAuthStackCredentialStore, DynamoCredentialStore>();
        builder.Services.AddSingleton<IAuthStackChallengeStore, DynamoChallengeStore>();
        builder.Services.AddSingleton<IAuthStackStatsStore, DynamoStatsStore>();
        builder.Services.AddSingleton<IAuthStackAuditStore, DynamoAuditStore>();
        builder.Services.AddSingleton<IAuthStackSamlAttemptStore, DynamoSamlAttemptStore>();
        builder.Services.AddSingleton<IAuthStackSamlProviderStore, DynamoSamlProviderStore>();

        return builder;
    }

    /// <summary>Adds in-memory storage — suitable for testing only.</summary>
    public static AuthStackBuilder AddInMemoryStores(this AuthStackBuilder builder)
    {
        // Registered as the concrete type first and the interfaces resolved from that single
        // instance: unlike the other backends, InMemory's state lives in the instance itself, so
        // IAuthStackUserStore and IAuthStackUserQuery must share one rather than each getting its
        // own singleton — otherwise a user created through one is invisible to the other.
        builder.Services.AddSingleton<InMemoryUserStore>();
        builder.Services.AddSingleton<IAuthStackUserStore>(sp => sp.GetRequiredService<InMemoryUserStore>());
        builder.Services.AddSingleton<IAuthStackUserQuery>(sp => sp.GetRequiredService<InMemoryUserStore>());

        builder.Services.AddSingleton<InMemorySessionStore>();
        builder.Services.AddSingleton<IAuthStackSessionStore>(sp => sp.GetRequiredService<InMemorySessionStore>());
        builder.Services.AddSingleton<IAuthStackSessionQuery>(sp => sp.GetRequiredService<InMemorySessionStore>());

        builder.Services.AddSingleton<IAuthStackStateStore, InMemoryStateStore>();
        builder.Services.AddSingleton<IAuthStackMagicLinkStore, InMemoryMagicLinkStore>();
        builder.Services.AddSingleton<IAuthStackCredentialStore, InMemoryCredentialStore>();
        builder.Services.AddSingleton<IAuthStackChallengeStore, InMemoryChallengeStore>();
        builder.Services.AddSingleton<IAuthStackStatsStore, InMemoryStatsStore>();
        builder.Services.AddSingleton<IAuthStackAuditStore, InMemoryAuditStore>();
        builder.Services.AddSingleton<IAuthStackSamlAttemptStore, InMemorySamlAttemptStore>();
        builder.Services.AddSingleton<IAuthStackSamlProviderStore, InMemorySamlProviderStore>();
        return builder;
    }

    /// <summary>Registers the named client a provider makes every request with, timed out after its
    /// <see cref="ProviderEntry.HttpTimeoutSeconds"/>. It goes through any handler the app adds
    /// to that name or to every client.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="providerId">The provider's id, which names the client.</param>
    /// <param name="entry">The provider's configuration.</param>
    private static void AddProviderHttpClient(IServiceCollection services, string providerId, ProviderEntry entry) =>
        services.AddHttpClient(ProviderHttpClient.NameFor(providerId), client =>
            client.Timeout = TimeSpan.FromSeconds(entry.HttpTimeoutSeconds));

    /// <summary>Trims the whitespace and then the trailing slashes from a base URL.</summary>
    /// <remarks>
    /// Whitespace goes first: a value read from an environment variable or a mounted file often ends
    /// in a newline, which the URL parser ignores but which would hide the slash from the trim. A value
    /// of slashes alone is kept as written, so the validator refuses it by name rather than reading it
    /// as unset. A null, which the binder writes for a JSON <c>null</c> that blanks an inherited value,
    /// is blank too.
    /// </remarks>
    /// <param name="url">The configured BackendUrl or FrontendUrl; null despite the property's type
    /// when the configuration holds a null.</param>
    /// <returns>The URL without surrounding whitespace or trailing slashes; blank stays blank.</returns>
    private static string TrimBaseUrl(string? url)
    {
        var trimmed = url?.Trim() ?? string.Empty;
        var withoutSlashes = trimmed.TrimEnd('/');
        return withoutSlashes.Length == 0 ? trimmed : withoutSlashes;
    }

    /// <summary>A domain in its ASCII form, such as <c>xn--bcher-kva.example</c> for <c>bücher.example</c>.
    /// An ASCII domain stays as written, and so does one that isn't a domain, for the validator to
    /// refuse.</summary>
    private static string AsciiDomain(string domain)
    {
        if (domain.All(char.IsAscii))
            return domain;
        try
        {
            return new IdnMapping().GetAscii(domain);
        }
        catch (ArgumentException)
        {
            return domain;
        }
    }
}
