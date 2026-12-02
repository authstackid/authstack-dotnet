using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Extensions;

public static class AuthStackBuilderRedisExtensions
{
    /// <summary>
    /// Registers Redis as the provider for all ephemeral stores (sessions, states, magic links,
    /// passkey challenges, and the record of SAML attempts).
    /// Future ephemeral store types are automatically covered by this call.
    /// <para>
    /// The app must separately register <c>IConnectionMultiplexer</c> in DI before building the
    /// service provider — typically:
    /// <code>services.AddSingleton&lt;IConnectionMultiplexer&gt;(ConnectionMultiplexer.Connect(...));</code>
    /// Requires Redis 6.2+ (<c>GETDEL</c> is used by the magic-link store).
    /// </para>
    /// </summary>
    public static AuthStackBuilder AddEphemeralStoresRedis(
        this AuthStackBuilder builder,
        Action<RedisOptions>? configure = null)
    {
        if (configure is not null)
            builder.Services.Configure(configure);
        else
            builder.Services.Configure<RedisOptions>(_ => { });

        // Once however many of the store calls an app makes: a second registration would list the same
        // startup failure twice.
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<RedisOptions>, RedisOptionsValidator>());
        builder.Services.AddOptions<RedisOptions>().ValidateOnStart();

        builder.Services.AddSingleton<IAuthStackSessionStore, RedisSessionStore>();
        builder.Services.AddSingleton<IAuthStackSessionQuery, RedisSessionStore>();
        builder.Services.AddSingleton<IAuthStackStateStore, RedisStateStore>();
        builder.Services.AddSingleton<IAuthStackMagicLinkStore, RedisMagicLinkStore>();
        builder.Services.AddSingleton<IAuthStackChallengeStore, RedisChallengeStore>();
        builder.Services.AddSingleton<IAuthStackSamlAttemptStore, RedisSamlAttemptStore>();
        return builder;
    }
}
