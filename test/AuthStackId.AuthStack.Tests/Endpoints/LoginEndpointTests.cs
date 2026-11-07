using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class LoginEndpointTests
{
    [Fact]
    public async Task Login_KnownProvider_RedirectsToProviderUrl()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=test",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location?.ToString();
        Assert.NotNull(location);
        Assert.StartsWith("https://test.provider/authorize", location);
        Assert.Contains("state=", location);
    }

    [Fact]
    public async Task Login_with_a_spoofed_host_sends_a_redirect_uri_on_backend_url()
    {
        await using var web = await TestWebApp.CreateAsync(
            extraConfig: new Dictionary<string, string?> { ["AuthStack:BackendUrl"] = "https://api.example.com" });

        var response = await web.Client.GetAsync("http://evil.example/authstack/oauth/login?provider=test",
            HttpCompletionOption.ResponseHeadersRead);

        var query = System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal("https://api.example.com/authstack/oauth/callback", query["redirect_uri"]);
    }

    // /oauth/login is reached by a navigation, so a request it can't serve is sent to the frontend
    // with ?error= rather than answered with a body that would render as raw text on the API origin.

    [Theory]
    [InlineData("/authstack/oauth/login?provider=unknown")]
    [InlineData("/authstack/oauth/login?provider=UNKNOWN")]
    public async Task Login_with_an_unknown_provider_redirects_to_the_frontend_with_provider_unknown(string url)
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        // The id came from the request, so it isn't repeated back.
        Assert.Equal("http://localhost:5173/auth/callback?error=provider_unknown", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Login_with_no_providers_configured_redirects_with_provider_unknown()
    {
        await using var web = await TestWebApp.CreateAsync(includeTestProvider: false);
        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=google",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("http://localhost:5173/auth/callback?error=provider_unknown", response.Headers.Location!.ToString());
    }

    [Theory]
    [InlineData("/authstack/oauth/login")]
    [InlineData("/authstack/oauth/login?provider=")]
    public async Task Login_without_a_provider_redirects_with_validation_error(string url)
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("http://localhost:5173/auth/callback?error=validation_error", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Login_when_the_provider_cannot_be_reached_redirects_with_provider_error()
    {
        // An OpenID Connect provider whose discovery document can't be fetched throws when the
        // authorization URL is built: no sign-in can start, and the person has done nothing wrong.
        await using var web = await TestWebApp.CreateAsync();
        web.Provider.AuthorizationUrlException =
            new InvalidOperationException("IDX20803: Unable to obtain configuration from the discovery endpoint.");

        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=test",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = new Uri(response.Headers.Location!.ToString());
        var query = System.Web.HttpUtility.ParseQueryString(location.Query);
        Assert.Equal("http://localhost:5173/auth/callback", location.GetLeftPart(UriPartial.Path));
        Assert.Equal("provider_error", query["error"]);
        Assert.Equal("test", query["provider"]);

        // The cookie that was to be bound to this sign-in is cleared again.
        var csrf = response.Headers.GetValues("Set-Cookie").Where(h => h.Contains("auth_state_csrf")).ToList();
        Assert.Contains("1970", csrf.Last());
    }

    [Fact]
    public async Task Login_CsrfCookie_PathScopedToOauthCallback()
    {
        // Regression guard: the CSRF cookie path must include the oauth/ segment so real browsers
        // send it to /authstack/oauth/callback, not just /authstack/callback.
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=test",
            HttpCompletionOption.ResponseHeadersRead);

        var setCookieHeader = response.Headers
            .GetValues("Set-Cookie")
            .FirstOrDefault(h => h.Contains("auth_state_csrf"));

        Assert.NotNull(setCookieHeader);
        Assert.Contains("path=/authstack/oauth/callback", setCookieHeader, StringComparison.OrdinalIgnoreCase);
    }
}
