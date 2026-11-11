using AuthStackId.AuthStack.Configuration;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>Startup refuses an origin a sign-in hook may redirect to that could never match, so an app
/// isn't left wondering why its redirect is ignored.</summary>
public class RedirectOriginsValidationTests
{
    private static Microsoft.Extensions.Options.ValidateOptionsResult Validate(params string[] origins) =>
        new AuthStackOptionsValidator().Validate(null, new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            BackendUrl = "https://api.example.com",
            RedirectOrigins = [.. origins],
        });

    [Theory]
    [InlineData("app.example.com")]
    [InlineData("/onboarding")]
    [InlineData("https://app.example.com/onboarding")]
    [InlineData("https://app.example.com?x=1")]
    [InlineData("https://app.example.com#x")]
    [InlineData("https://user@app.example.com")]
    [InlineData("ftp://app.example.com")]
    public void Refuses_an_entry_that_is_not_an_origin(string origin)
    {
        var result = Validate(origin);

        Assert.False(result.Succeeded);
        Assert.Contains($"RedirectOrigins entry '{origin}'", Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("https://app.example.com")]
    [InlineData("https://app.example.com/")]
    [InlineData("http://localhost:3000")]
    public void Accepts_an_origin(string origin)
    {
        Assert.True(Validate(origin).Succeeded);
    }

    [Fact]
    public void Needs_no_origins()
    {
        Assert.True(Validate().Succeeded);
    }
}
