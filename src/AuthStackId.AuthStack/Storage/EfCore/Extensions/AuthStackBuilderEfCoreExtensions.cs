using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Extensions;

public static class AuthStackBuilderEfCoreExtensions
{
    /// <summary>
    /// Registers EF Core as the user store (non-ephemeral — permanent identity records), and the
    /// passkey credential store and the store of the SAML providers added in the admin area, which are
    /// kept for good too.
    /// <para>
    /// The app must separately call
    /// <c>services.AddDbContextFactory&lt;AuthStackDbContext&gt;(opts => opts.Use...())</c>
    /// before building the service provider. If missing, DI throws
    /// <c>InvalidOperationException: No service for type IDbContextFactory&lt;AuthStackDbContext&gt;</c>
    /// at first store resolution.
    /// </para>
    /// </summary>
    public static AuthStackBuilder AddUserStoreEfCore(
        this AuthStackBuilder builder,
        Action<EfCoreOptions>? configure = null)
    {
        RegisterOptions(builder, configure);
        builder.Services.AddSingleton<IAuthStackUserStore, EfCoreUserStore>();
        builder.Services.AddSingleton<IAuthStackUserQuery, EfCoreUserStore>();
        builder.Services.AddSingleton<IAuthStackCredentialStore, EfCoreCredentialStore>();
        builder.Services.AddSingleton<IAuthStackSamlProviderStore, EfCoreSamlProviderStore>();
        return builder;
    }

    /// <summary>
    /// Registers EF Core as the provider for all ephemeral stores (sessions, states, magic links,
    /// and passkey challenges).
    /// Future ephemeral store types are automatically covered by this call.
    /// <para>
    /// The app must separately call <c>services.AddDbContextFactory&lt;AuthStackDbContext&gt;</c> —
    /// see <see cref="AddUserStoreEfCore"/> for details.
    /// </para>
    /// </summary>
    public static AuthStackBuilder AddEphemeralStoresEfCore(
        this AuthStackBuilder builder,
        Action<EfCoreOptions>? configure = null)
    {
        RegisterOptions(builder, configure);
        builder.Services.AddSingleton<IAuthStackSessionStore, EfCoreSessionStore>();
        builder.Services.AddSingleton<IAuthStackSessionQuery, EfCoreSessionStore>();
        builder.Services.AddSingleton<IAuthStackStateStore, EfCoreStateStore>();
        builder.Services.AddSingleton<IAuthStackMagicLinkStore, EfCoreMagicLinkStore>();
        builder.Services.AddSingleton<IAuthStackChallengeStore, EfCoreChallengeStore>();
        builder.Services.AddSingleton<IAuthStackSamlAttemptStore, EfCoreSamlAttemptStore>();
        return builder;
    }

    /// <summary>
    /// Registers EF Core as the provider for all stores (user, sessions, states, magic links,
    /// passkeys, and the SAML providers and attempts of the admin area).
    /// Equivalent to calling <see cref="AddUserStoreEfCore"/> and <see cref="AddEphemeralStoresEfCore"/>
    /// with the same options. The app must separately call
    /// <c>services.AddDbContextFactory&lt;AuthStackDbContext&gt;</c>.
    /// </summary>
    public static AuthStackBuilder AddAllStoresEfCore(
        this AuthStackBuilder builder,
        Action<EfCoreOptions>? configure = null)
    {
        RegisterOptions(builder, configure);
        builder.Services.AddSingleton<IAuthStackUserStore, EfCoreUserStore>();
        builder.Services.AddSingleton<IAuthStackUserQuery, EfCoreUserStore>();
        builder.Services.AddSingleton<IAuthStackSessionStore, EfCoreSessionStore>();
        builder.Services.AddSingleton<IAuthStackSessionQuery, EfCoreSessionStore>();
        builder.Services.AddSingleton<IAuthStackStateStore, EfCoreStateStore>();
        builder.Services.AddSingleton<IAuthStackMagicLinkStore, EfCoreMagicLinkStore>();
        builder.Services.AddSingleton<IAuthStackCredentialStore, EfCoreCredentialStore>();
        builder.Services.AddSingleton<IAuthStackChallengeStore, EfCoreChallengeStore>();
        builder.Services.AddSingleton<IAuthStackStatsStore, EfCoreStatsStore>();
        builder.Services.AddSingleton<IAuthStackAuditStore, EfCoreAuditStore>();
        builder.Services.AddSingleton<IAuthStackSamlAttemptStore, EfCoreSamlAttemptStore>();
        builder.Services.AddSingleton<IAuthStackSamlProviderStore, EfCoreSamlProviderStore>();
        return builder;
    }

    private static void RegisterOptions(AuthStackBuilder builder, Action<EfCoreOptions>? configure)
    {
        if (configure is not null)
            builder.Services.Configure(configure);
        else
            builder.Services.Configure<EfCoreOptions>(_ => { });

        // Once however many of the store calls an app makes: a second registration would list the same
        // startup failure twice.
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<EfCoreOptions>, EfCoreOptionsValidator>());
        builder.Services.AddOptions<EfCoreOptions>().ValidateOnStart();
    }
}
