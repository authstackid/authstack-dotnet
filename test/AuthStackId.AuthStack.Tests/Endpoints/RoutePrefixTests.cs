using System.Net.Http.Json;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The route prefix names the paths of cookies and the callback URL. The routes may sit at the
/// root (an empty prefix), and joining the prefix by hand gave "//oauth/callback" there.</summary>
public class RoutePrefixTests
{
    [Theory]
    [InlineData("authstack", "", "/authstack/")]
    [InlineData("authstack", "oauth/callback", "/authstack/oauth/callback")]
    [InlineData("/api/auth/", "oauth/callback", "/api/auth/oauth/callback")]
    [InlineData("", "", "/")]
    [InlineData("", "oauth/callback", "/oauth/callback")]
    [InlineData("/", "oauth/callback", "/oauth/callback")]
    public void Of_joins_the_prefix_without_doubling_a_slash(string prefix, string rest, string expected)
    {
        Assert.Equal(expected, RoutePath.Of(prefix, rest));
    }

    [Fact]
    public async Task Login_with_an_empty_prefix_scopes_the_csrf_cookie_to_the_callback_at_the_root()
    {
        await using var web = await TestWebApp.CreateAsync(prefix: "");

        var response = await web.Client.GetAsync("/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        var cookie = response.Headers.GetValues("Set-Cookie").Single(h => h.Contains("auth_state_csrf"));
        Assert.Contains("path=/oauth/callback", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("path=//", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Login_with_an_empty_prefix_sends_the_provider_a_redirect_uri_without_a_double_slash()
    {
        await using var web = await TestWebApp.CreateAsync(prefix: "");

        var response = await web.Client.GetAsync("/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        var query = System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal("http://localhost/oauth/callback", query["redirect_uri"]);
    }

    [Fact]
    public async Task Sign_in_with_an_empty_prefix_sets_the_refresh_cookie_for_the_whole_site()
    {
        await using var web = await TestWebApp.CreateAsync(prefix: "");
        var state = web.CreateTestState("test");
        var callback = await web.Client.GetAsync(
            $"/oauth/callback?code=any&state={Uri.EscapeDataString(state)}", HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);
        var exchange = await web.Client.PostAsJsonAsync("/exchange", new { state = nonce });
        exchange.EnsureSuccessStatusCode();

        var register = await web.Client.PostAsJsonAsync("/register", new { state = nonce, name = "Test User" });

        register.EnsureSuccessStatusCode();
        var cookie = register.Headers.GetValues("Set-Cookie").Single(h => h.StartsWith("auth_rt=", StringComparison.Ordinal));
        Assert.Contains("path=/;", cookie + ";", StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("path=//", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Login_with_a_slashed_prefix_scopes_the_csrf_cookie_under_it()
    {
        await using var web = await TestWebApp.CreateAsync(prefix: "/api/auth/");

        var response = await web.Client.GetAsync("/api/auth/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        var cookie = response.Headers.GetValues("Set-Cookie").Single(h => h.Contains("auth_state_csrf"));
        Assert.Contains("path=/api/auth/oauth/callback", cookie, StringComparison.OrdinalIgnoreCase);
    }
}
