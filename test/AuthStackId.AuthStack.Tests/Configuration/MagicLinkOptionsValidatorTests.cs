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

    [Theory]
    [InlineData("smtp", false)]
    [InlineData("smtp", true)]
    [InlineData("SMTP", false)]
    public void Validate_UseSslOnTheSmtpSender_Fails(string type, bool useStartTls)
    {
        var options = Configured();
        options.Sender = new SenderOptions { Type = type, Host = "smtp.example.com", UseSsl = true, UseStartTls = useStartTls };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("Sender UseSsl (implicit SSL, port 465) is not supported", result.Failures!.First());
    }

    [Fact]
    public void Validate_UseStartTlsAlone_Succeeds()
    {
        var options = Configured();
        options.Sender = new SenderOptions { Type = "smtp", Host = "smtp.example.com", UseStartTls = true };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_UseSslOnTheSesSender_Succeeds()
    {
        var options = Configured();
        options.Sender = new SenderOptions { Type = "ses", Region = "us-east-1", UseSsl = true };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_NotConfigured_IgnoresUseSsl()
    {
        var options = new MagicLinkOptions { Sender = new SenderOptions { UseSsl = true } };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_NotConfigured_IgnoresTheSendLimit()
    {
        var options = new MagicLinkOptions { SendLimit = new SendLimitOptions() };

        var result = new MagicLinkOptionsValidator().Validate(null, options);

        Assert.True(result.Succeeded);
    }
}
