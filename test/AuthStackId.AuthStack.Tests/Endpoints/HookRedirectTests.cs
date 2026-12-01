using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The destination a sign-in hook chooses is sent to the frontend, which navigates there on its
/// own, so the backend lets through only a path on the app or a URL on the app's own origin.</summary>
public class HookRedirectTests
{
    private static readonly AuthStackSite Configured = new(FrontendUrl: "https://app.example.com", BackendUrl: "");

    [Theory]
    [InlineData("/")]
    [InlineData("/onboarding")]
    [InlineData("/invite/accept?code=abc#step-2")]
    [InlineData("https://app.example.com/welcome")]
    [InlineData("https://APP.example.com:443/welcome")]
    public void Lets_through_a_path_on_the_app_and_a_url_on_its_origin(string url)
    {
        Assert.Equal(url, HookRedirect.Of(AuthStackResult.Redirect(url), Configured, NullLogger.Instance));
    }

    [Theory]
    // Another site, in the spellings that get past a naive prefix or host check.
    [InlineData("https://evil.example/phish")]
    [InlineData("https://app.example.com.evil.example/")]
    [InlineData("https://evil.example/https://app.example.com")]
    [InlineData("https://app.example.com@evil.example/")]
    [InlineData("https://app.example.com:8443/")]
    [InlineData("https://admin.example.com/")]
    [InlineData("http://app.example.com/welcome")]
    // A path that a browser reads as a host.
    [InlineData("//evil.example")]
    [InlineData("/\\evil.example")]
    [InlineData("/\t/evil.example")]
    [InlineData("/\n/evil.example")]
    // Not a destination at all.
    [InlineData("onboarding")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/html,x")]
    [InlineData("file:///etc/passwd")]
    [InlineData("\\\\evil.example\\share")]
    public void Drops_any_other_destination(string url)
    {
        Assert.Null(HookRedirect.Of(AuthStackResult.Redirect(url), Configured, NullLogger.Instance));
    }

    [Fact]
    public void Gives_nothing_when_the_hook_chose_nothing()
    {
        Assert.Null(HookRedirect.Of(AuthStackResult.Default(), Configured, NullLogger.Instance));
        Assert.Null(HookRedirect.Of(AuthStackResult.Redirect(""), Configured, NullLogger.Instance));
    }

    [Fact]
    public void Takes_the_backend_url_as_the_apps_own_origin_when_there_is_no_frontend_url()
    {
        var site = new AuthStackSite(FrontendUrl: "", BackendUrl: "https://api.example.com");

        Assert.Equal("https://api.example.com/x", HookRedirect.Of(AuthStackResult.Redirect("https://api.example.com/x"), site, NullLogger.Instance));
        Assert.Null(HookRedirect.Of(AuthStackResult.Redirect("https://app.example.com/x"), site, NullLogger.Instance));
    }

    [Fact]
    public void Lets_through_only_the_origin_of_the_site_the_sign_in_is_on()
    {
        // Two sites of one app: a session made on the vault is the vault's alone, so its hook can't send
        // the person on to the other site.
        var vault = new AuthStackSite(FrontendUrl: "https://vault.example.com", BackendUrl: "https://vault.example.com");

        Assert.Equal("https://vault.example.com/items", HookRedirect.Of(AuthStackResult.Redirect("https://vault.example.com/items"), vault, NullLogger.Instance));
        Assert.Null(HookRedirect.Of(AuthStackResult.Redirect("https://example.com/notes"), vault, NullLogger.Instance));
    }

    [Theory]
    // A browser sends bücher.example as xn--bcher-kva.example, and the configuration and the hook may
    // each write it either way.
    [InlineData("https://bücher.example", "https://xn--bcher-kva.example/welcome")]
    [InlineData("https://xn--bcher-kva.example", "https://bücher.example/welcome")]
    [InlineData("https://bücher.example", "https://BÜCHER.example/welcome")]
    public void Lets_through_the_sites_unicode_host_in_either_form(string frontend, string url)
    {
        var site = new AuthStackSite(FrontendUrl: frontend, BackendUrl: "");

        Assert.Equal(url, HookRedirect.Of(AuthStackResult.Redirect(url), site, NullLogger.Instance));
        Assert.Null(HookRedirect.Of(AuthStackResult.Redirect("https://bucher.example/welcome"), site, NullLogger.Instance));
    }

    [Fact]
    public void Lets_through_a_path_only_for_a_sign_in_on_none_of_the_apps_sites()
    {
        Assert.Equal("/onboarding", HookRedirect.Of(AuthStackResult.Redirect("/onboarding"), site: null, NullLogger.Instance));
        Assert.Null(HookRedirect.Of(AuthStackResult.Redirect("https://app.example.com/welcome"), site: null, NullLogger.Instance));
    }

    [Fact]
    public void Warns_without_putting_the_url_in_the_log()
    {
        var logs = new CapturingLoggerProvider();
        using var factory = LoggerFactory.Create(b => b.AddProvider(logs).SetMinimumLevel(LogLevel.Trace));

        HookRedirect.Of(AuthStackResult.Redirect("https://evil.example/phish?token=secret-value"), Configured, factory.CreateLogger("test"));

        var entry = Assert.Single(logs.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("https://evil.example", entry.Text);
        Assert.DoesNotContain("secret-value", entry.Text);
    }

    // ── The sign-in endpoints ────────────────────────────────────────────────

    [Fact]
    public async Task Magic_link_sign_in_returns_a_path_the_hook_chose()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        web.Hooks.RedirectTo = "/onboarding";

        var body = await VerifyMagicLinkAsync(web);

        Assert.Equal("/onboarding", body.GetProperty("redirectUrl").GetString());
    }

    [Fact]
    public async Task Magic_link_sign_in_drops_a_destination_on_another_site()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        web.Hooks.RedirectTo = "https://evil.example/phish";

        var body = await VerifyMagicLinkAsync(web);

        // The answer leaves out a field that has no value (ContractResults).
        Assert.False(body.TryGetProperty("redirectUrl", out _));
    }

    [Theory]
    [InlineData("/welcome", "/welcome")]
    [InlineData("https://evil.example/phish", null)]
    public async Task OAuth_sign_in_and_registration_keep_only_a_destination_that_passes(string chosen, string? expected)
    {
        await using var web = await TestWebApp.CreateAsync();
        web.Hooks.RedirectTo = chosen;

        // A new person: the hook runs at /register.
        var state = web.CreateTestState("test");
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}", HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);
        var registered = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });
        registered.EnsureSuccessStatusCode();
        Assert.Equal(expected, RedirectUrlOf(await registered.Content.ReadFromJsonAsync<JsonElement>()));

        // The same person returning: the hook runs at the callback, and /exchange hands it over.
        var again = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(web.CreateTestState("test"))}",
            HttpCompletionOption.ResponseHeadersRead);
        var exchanged = await web.ExchangeAsync(TestWebApp.NonceFrom(again));
        exchanged.EnsureSuccessStatusCode();
        Assert.Equal(expected, RedirectUrlOf(await exchanged.Content.ReadFromJsonAsync<JsonElement>()));
    }

    private static string? RedirectUrlOf(JsonElement body) =>
        body.TryGetProperty("redirectUrl", out var url) ? url.GetString() : null;

    [Theory]
    [InlineData("/welcome", "/welcome")]
    [InlineData("https://evil.example/phish", null)]
    public async Task Passkey_sign_in_returns_only_a_destination_that_passes(string chosen, string? expected)
    {
        await using var web = await PasskeyEndpointsTests.CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        web.Hooks.RedirectTo = chosen;

        await PasskeyEndpointsTests.AddPasskeyAsync(web, authenticator, "new@example.com");

        var signedIn = await PasskeyEndpointsTests.SignInAsync(web, authenticator);
        signedIn.EnsureSuccessStatusCode();
        Assert.Equal(expected, RedirectUrlOf(await signedIn.Content.ReadFromJsonAsync<JsonElement>()));
    }

    private static async Task<JsonElement> VerifyMagicLinkAsync(TestWebApp web)
    {
        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" })).EnsureSuccessStatusCode();
        var token = TestWebApp.TokenFrom(web.EmailSender!.Sent[0].Html);
        var response = await web.Client.PostAsJsonAsync("/authstack/magic-link/verify", new { token });
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }
}
