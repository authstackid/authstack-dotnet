using AuthStackId.AuthStack.Configuration;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class MagicLinkOptionsValidatorTests
{
    private static MagicLinkOptions Configured() => new() { FromAddress = "noreply@example.com" };

    [Fact]
    public void Validate_DefaultSendLimit_Succeeds()
    {
        var result = new MagicLinkOptionsValidator().Validate(null, Configured());

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(0, 10, "MaxSends")]
    [InlineData(-1, 10, "MaxSends")]
    [InlineData(3, 0, "WindowMinutes")]
    [InlineData(3, -5, "WindowMinutes")]
    public void Validate_SendLimitBelowOne_Fails(int maxSends, int windowMinutes, string setting)
    {
        var options = Configured();
        options.SendLimit = new SendLimitOptions { MaxSends = maxSends, WindowMinutes = windowMinutes };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains($"SendLimit {setting} must be greater than zero", result.Failures!.First());
    }

    [Fact]
    public void Validate_NotConfigured_IgnoresTheSendLimit()
    {
        var options = new MagicLinkOptions { SendLimit = new SendLimitOptions() };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.True(result.Succeeded);
    }
}
