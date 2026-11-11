using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.Redis;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>That the real store registrations run the check of the rotation marker's lifetime against
/// the grace, not only that the validators work when called: deleting the registration must fail here.</summary>
public class StoreOptionsWiringTests
{
    private static ServiceCollection Services()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AuthStack:JwtSecret"] = "test-secret-must-be-at-least-32-chars!!",
                ["AuthStack:JwtIssuer"] = "test-issuer",
                ["AuthStack:FrontendUrl"] = "http://localhost:5173",
                // The default grace is 10 seconds.
            })
            .Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(config);
        return services;
    }

    // What a host does before it starts: runs the startup validation that ValidateOnStart registers. A
    // registration that lost it would let a bad value through to the first request, which resolving the
    // options alone would not show.
    private static string StartupFailure(ServiceProvider provider)
    {
        var failure = Assert.ThrowsAny<Exception>(() => provider.GetRequiredService<IStartupValidator>().Validate());
        return failure.ToString();
    }

    private static IConfiguration ConfigOf(ServiceCollection services) =>
        services.BuildServiceProvider().GetRequiredService<IConfiguration>();

    [Fact]
    public void AddAllStoresEfCore_refuses_a_marker_lifetime_shorter_than_the_grace_at_startup()
    {
        var services = Services();
        services.AddAuthStack(ConfigOf(services)).AddAllStoresEfCore(o => o.RotationTombstoneTtl = TimeSpan.FromSeconds(5));
        using var provider = services.BuildServiceProvider();

        Assert.Contains("EfCoreOptions.RotationTombstoneTtl", StartupFailure(provider));
    }

    [Fact]
    public void AddEphemeralStoresRedis_refuses_a_marker_lifetime_shorter_than_the_grace_at_startup()
    {
        var services = Services();
        services.AddAuthStack(ConfigOf(services)).AddEphemeralStoresRedis(o => o.RotationTombstoneTtl = TimeSpan.FromSeconds(5));
        using var provider = services.BuildServiceProvider();

        Assert.Contains("RedisOptions.RotationTombstoneTtl", StartupFailure(provider));
    }

    [Fact]
    public void A_host_that_calls_both_ef_core_registrations_gets_the_failure_once()
    {
        var services = Services();
        var builder = services.AddAuthStack(ConfigOf(services));
        builder.AddUserStoreEfCore(o => o.RotationTombstoneTtl = TimeSpan.FromSeconds(5));
        builder.AddEphemeralStoresEfCore(o => o.RotationTombstoneTtl = TimeSpan.FromSeconds(5));
        using var provider = services.BuildServiceProvider();

        var failure = StartupFailure(provider);

        Assert.Single(System.Text.RegularExpressions.Regex.Matches(failure, "EfCoreOptions.RotationTombstoneTtl"));
    }

    [Fact]
    public void The_default_marker_lifetimes_start()
    {
        var services = Services();
        services.AddAuthStack(ConfigOf(services)).AddAllStoresEfCore();
        services.AddAuthStack(ConfigOf(services)).AddEphemeralStoresRedis();
        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.Equal(TimeSpan.FromSeconds(60), provider.GetRequiredService<IOptions<EfCoreOptions>>().Value.RotationTombstoneTtl);
        Assert.Equal(TimeSpan.FromSeconds(60), provider.GetRequiredService<IOptions<RedisOptions>>().Value.RotationTombstoneTtl);
    }
}
