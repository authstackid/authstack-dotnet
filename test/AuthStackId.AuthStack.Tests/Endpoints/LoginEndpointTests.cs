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

    [Fact]
    public async Task Login_UnknownProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=unknown");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_NoProviders_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync(includeTestProvider: false);
        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=google");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_MissingProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/authstack/oauth/login");

        // ASP.NET model binding fails when required parameter is missing
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_EmptyProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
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
