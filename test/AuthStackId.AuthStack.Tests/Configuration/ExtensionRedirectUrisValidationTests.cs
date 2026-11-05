using AuthStackId.AuthStack.Configuration;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>Startup refuses the extension flow without somewhere safe to send its result.</summary>
public class ExtensionRedirectUrisValidationTests
{
    private static AuthStackOptions Options(AuthFlows flows, params string[] redirectUris) => new()
    {
        JwtSecret = "test-secret-must-be-at-least-32-chars!!",
        JwtIssuer = "test-issuer",
        BackendUrl = "https://api.example.com",
        Flows = flows,
        ExtensionRedirectUris = [.. redirectUris]
    };

    private static Microsoft.Extensions.Options.ValidateOptionsResult Validate(AuthStackOptions options) =>
        new AuthStackOptionsValidator().Validate(null, options);

    [Fact]
    public void Refuses_the_extension_flow_with_no_redirect_uri()
    {
        var result = Validate(Options(AuthFlows.Web | AuthFlows.Extension));

        Assert.False(result.Succeeded);
        Assert.Contains("ExtensionRedirectUris must list", Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("http://abcdefghijklmnop.chromiumapp.org/")]
    [InlineData("chromiumapp.org/callback")]
    [InlineData("/callback")]
    [InlineData("https://abcdefghijklmnop.chromiumapp.org/#done")]
    public void Refuses_a_redirect_uri_that_is_not_absolute_https_without_a_fragment(string uri)
    {
        var result = Validate(Options(AuthFlows.Extension, uri));

        Assert.False(result.Succeeded);
        Assert.Contains($"entry '{uri}'", Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("https://abcdefghijklmnop.chromiumapp.org/")]
    [InlineData("https://abcdefghijklmnop.chromiumapp.org/callback?app=1")]
    [InlineData("https://0123456789abcdef.extensions.allizom.org/")]
    public void Accepts_an_extension_redirect_uri(string uri)
    {
        Assert.True(Validate(Options(AuthFlows.Web | AuthFlows.Extension, uri)).Succeeded);
    }

    [Fact]
    public void Ignores_redirect_uris_when_the_extension_flow_is_off()
    {
        // The setting does nothing without the flow, so an empty or stale list is no reason to stop.
        Assert.True(Validate(Options(AuthFlows.Web)).Succeeded);
        Assert.True(Validate(Options(AuthFlows.Web, "not a uri")).Succeeded);
    }
}
