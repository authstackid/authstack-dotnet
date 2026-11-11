using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.Redis;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class RotationGraceValidationTests
{
    private static AuthStackOptions Options(int graceSeconds) => new()
    {
        JwtSecret = new string('x', 32),
        JwtIssuer = "test-issuer",
        FrontendUrl = "https://example.com",
        RotationGraceSeconds = graceSeconds,
    };

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(60)]
    public void The_grace_up_to_the_longest_a_store_keeps_a_marker_is_accepted(int graceSeconds)
    {
        var result = new AuthStackOptionsValidator().Validate(null, Options(graceSeconds));

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void A_grace_longer_than_any_store_keeps_a_marker_is_refused()
    {
        var result = new AuthStackOptionsValidator().Validate(null, Options(61));

        Assert.False(result.Succeeded);
        Assert.Contains("RotationGraceSeconds must be at most 60", Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData(60, 10, true)]
    [InlineData(10, 10, true)]
    [InlineData(9, 10, false)]
    [InlineData(5, 60, false)]
    public void Redis_refuses_a_marker_lifetime_shorter_than_the_grace(int ttlSeconds, int graceSeconds, bool accepted)
    {
        var validator = new RedisOptionsValidator(Microsoft.Extensions.Options.Options.Create(Options(graceSeconds)));

        var result = validator.Validate(null, new RedisOptions { RotationTombstoneTtl = TimeSpan.FromSeconds(ttlSeconds) });

        Assert.Equal(accepted, result.Succeeded);
        if (!accepted)
            Assert.Contains("RedisOptions.RotationTombstoneTtl", Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData(60, 10, true)]
    [InlineData(10, 10, true)]
    [InlineData(9, 10, false)]
    [InlineData(5, 60, false)]
    public void EfCore_refuses_a_marker_lifetime_shorter_than_the_grace(int ttlSeconds, int graceSeconds, bool accepted)
    {
        var validator = new EfCoreOptionsValidator(Microsoft.Extensions.Options.Options.Create(Options(graceSeconds)));

        var result = validator.Validate(null, new EfCoreOptions { RotationTombstoneTtl = TimeSpan.FromSeconds(ttlSeconds) });

        Assert.Equal(accepted, result.Succeeded);
        if (!accepted)
            Assert.Contains("EfCoreOptions.RotationTombstoneTtl", Assert.Single(result.Failures!));
    }

    [Fact]
    public void Startup_fails_when_the_redis_marker_is_shorter_than_the_grace()
    {
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        services.AddSingleton<IValidateOptions<RedisOptions>, RedisOptionsValidator>();
        services.AddOptions<RedisOptions>().Configure(o => o.RotationTombstoneTtl = TimeSpan.FromSeconds(5));
        services.AddSingleton(Microsoft.Extensions.Options.Options.Create(Options(10)));
        using var provider = services.BuildServiceProvider();

        var failure = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<RedisOptions>>().Value);

        Assert.Contains("RedisOptions.RotationTombstoneTtl", Assert.Single(failure.Failures));
    }
}
