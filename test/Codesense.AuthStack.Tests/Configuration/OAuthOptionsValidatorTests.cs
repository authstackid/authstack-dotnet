using Codesense.AuthStack.Configuration;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Tests.Configuration;

public class AuthStackOptionsValidatorTests
{
    [Fact]
    public void Validate_JwtSecretTooShort_Fails()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "short", // Less than 32 chars
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://example.com"
        };

        var result = validator.Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("JwtSecret must be at least 32 characters", result.Failures!.First());
    }

    [Fact]
    public void Validate_JwtIssuerEmpty_Fails()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "", // Empty
            FrontendUrl = "https://example.com"
        };

        var result = validator.Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("JwtIssuer must not be empty", result.Failures!.First());
    }

    [Fact]
    public void Validate_BothUrlsMissing_Fails()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "", // Empty
            CallbackBaseUrl = "" // Empty
        };

        var result = validator.Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("Either AuthStackOptions.FrontendUrl or AuthStackOptions.CallbackBaseUrl must be configured", result.Failures!.First());
    }

    [Fact]
    public void Validate_ValidOptions_Succeeds()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://app.example.com",
            CallbackBaseUrl = "https://api.example.com"
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_FrontendUrlOnly_Succeeds()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://app.example.com",
            CallbackBaseUrl = ""
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_CallbackBaseUrlOnly_Succeeds()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "",
            CallbackBaseUrl = "https://api.example.com"
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }
}
