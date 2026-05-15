using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Hooks;
using Codesense.AuthStack.Providers;
using Codesense.AuthStack.Providers.GitHub;
using Codesense.AuthStack.Providers.Google;
using Codesense.AuthStack.Providers.Microsoft;
using Codesense.AuthStack.Services;
using Codesense.AuthStack.Storage;
using Codesense.AuthStack.Storage.Dynamo;
using Codesense.AuthStack.Storage.InMemory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Extensions;

public static class ServiceCollectionExtensions
{
    /// <summary>Registers AuthStack services. Chain .AddDynamoStores() or .AddInMemoryStores()
    /// to complete the setup.</summary>
    public static AuthStackBuilder AddAuthStack(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.Configure<AuthStackOptions>(configuration.GetSection(AuthStackOptions.SectionName));

        // Fail fast at startup if required options are missing or insecure.
        services.AddSingleton<IValidateOptions<AuthStackOptions>, AuthStackOptionsValidator>();
        services.AddOptions<AuthStackOptions>().ValidateOnStart();

        services.AddScoped<IAuthService, AuthService>();
        services.AddHttpClient();

        // Eagerly bind options to determine which providers are configured.
        // Each configured provider is registered as IAuthStackOAuthProvider so DI collects
        // them all into IEnumerable<IAuthStackOAuthProvider> — test providers can be added
        // via services.AddScoped<IAuthStackOAuthProvider, MyTestProvider>().
        var opts = new AuthStackOptions();
        configuration.GetSection(AuthStackOptions.SectionName).Bind(opts);

        if (opts.Google.IsConfigured)
            services.AddScoped<IAuthStackOAuthProvider, GoogleOAuthProvider>();
        if (opts.Microsoft.IsConfigured)
        {
            // Named client for OIDC metadata fetches — goes through any DI-registered handlers
            // (Polly, logging) rather than bypassing them with `new HttpClient`.
            services.AddHttpClient("authstack-microsoft-metadata", client =>
            {
                client.Timeout = TimeSpan.FromSeconds(opts.Microsoft.HttpTimeoutSeconds);
            });
            // Singleton so the ConfigurationManager<OpenIdConnectConfiguration> (and its JWKS cache)
            // survives across requests. All dependencies (IHttpClientFactory, IOptionsMonitor, ILogger)
            // support singleton lifetime.
            services.AddSingleton<IAuthStackOAuthProvider, MicrosoftOAuthProvider>();
        }
        if (opts.GitHub.IsConfigured)
            services.AddScoped<IAuthStackOAuthProvider, GitHubOAuthProvider>();

        // Default no-op hooks — overridden by WithHooks<T>()
        services.AddScoped<IAuthStackHooks, NullAuthStackHooks>();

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
        builder.Services.AddSingleton<DynamoAuthDb>();
        builder.Services.AddSingleton<IAuthStackIdentityStore, DynamoIdentityStore>();
        builder.Services.AddSingleton<IAuthStackSessionStore, DynamoSessionStore>();

        // IAuthStackStateStore is required for both the web nonce-exchange flow and the extension flow
        builder.Services.AddSingleton<IAuthStackStateStore, DynamoStateStore>();

        return builder;
    }

    /// <summary>Adds in-memory storage — suitable for testing only.</summary>
    public static AuthStackBuilder AddInMemoryStores(this AuthStackBuilder builder)
    {
        builder.Services.AddSingleton<IAuthStackIdentityStore, InMemoryIdentityStore>();
        builder.Services.AddSingleton<IAuthStackSessionStore, InMemorySessionStore>();
        builder.Services.AddSingleton<IAuthStackStateStore, InMemoryStateStore>();
        return builder;
    }
}
