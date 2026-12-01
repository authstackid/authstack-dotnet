using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Tests.TestSupport;
using Fido2NetLib;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>An app on several sites with one backend, each site forwarding AuthStack's routes on its own
/// origin: a sign-in begun on a site ends on that site, a request on no site gets nothing to follow, and
/// an app on one site signs in as it did before sites existed.</summary>
public class SitesTests
{
    private const string App = "http://app.localhost";
    private const string AppFrontend = "http://app.localhost:5173";
    private const string Vault = "http://vault.localhost";
    private const string VaultFrontend = "http://vault.localhost:5175";

    /// <summary>Two sites, and no FrontendUrl or BackendUrl of the app's own: the harness's are blanked.</summary>
    private static readonly Dictionary<string, string?> TwoSites = new()
    {
        ["AuthStack:BackendUrl"] = null,
        ["AuthStack:FrontendUrl"] = null,
        ["AuthStack:Sites:0:BackendUrl"] = App,
        ["AuthStack:Sites:0:FrontendUrl"] = AppFrontend,
        ["AuthStack:Sites:1:BackendUrl"] = Vault,
        ["AuthStack:Sites:1:FrontendUrl"] = VaultFrontend,
    };

    // ── Two sites ────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(App, AppFrontend)]
    [InlineData(Vault, VaultFrontend)]
    public async Task A_magic_link_asked_for_on_a_site_opens_that_sites_callback(string site, string frontend)
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, extraConfig: TwoSites);

        var response = await web.Client.PostAsJsonAsync($"{site}/authstack/magic-link/send", new { email = "ana@example.com" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var link = TestWebApp.LinkFrom(Assert.Single(web.EmailSender!.Sent).Html);
        Assert.StartsWith($"{frontend}/auth/callback#token=", link);
    }

    [Theory]
    [InlineData(App, AppFrontend)]
    [InlineData(Vault, VaultFrontend)]
    public async Task A_provider_sign_in_started_on_a_site_comes_back_to_it_signed_in_there(string site, string frontend)
    {
        await using var web = await TestWebApp.CreateAsync(extraConfig: TwoSites);

        var login = await web.Client.GetAsync($"{site}/authstack/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);
        var query = HttpUtility.ParseQueryString(login.Headers.Location!.Query);
        Assert.Equal($"{site}/authstack/oauth/callback", query["redirect_uri"]);

        // The provider sends the browser back to the callback it was given, on the same site.
        var callback = await web.Client.GetAsync(
            $"{site}/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(query["state"]!)}",
            HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal($"{site}/authstack/oauth/callback", web.Provider.LastRedirectUri);
        Assert.StartsWith($"{frontend}/auth/callback#nonce=", callback.Headers.Location!.ToString());

        // A new person confirms on the same site, and is signed in there.
        var register = await web.Client.PostAsJsonAsync(
            $"{site}/authstack/register", new { state = TestWebApp.NonceFrom(callback), name = "Ana" });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        Assert.NotNull(web.GetRefreshToken());
    }

    [Fact]
    public async Task A_failed_sign_in_goes_back_to_the_site_it_began_on()
    {
        await using var web = await TestWebApp.CreateAsync(extraConfig: TwoSites);

        var response = await web.Client.GetAsync($"{Vault}/authstack/oauth/login?provider=nope", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal($"{VaultFrontend}/auth/callback?error=provider_unknown", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task A_hooks_redirect_passes_only_on_the_site_the_sign_in_is_on()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, extraConfig: TwoSites);

        web.Hooks.RedirectTo = $"{VaultFrontend}/items";
        Assert.Equal($"{VaultFrontend}/items", await MagicLinkRedirectAsync(web, Vault));

        web.Hooks.RedirectTo = $"{AppFrontend}/notes";
        Assert.Null(await MagicLinkRedirectAsync(web, Vault));
    }

    [Fact]
    public async Task A_site_with_a_unicode_host_is_matched_by_the_form_the_browser_sends()
    {
        // A browser sends bücher.localhost as xn--bcher-kva.localhost; the configuration may write either.
        var config = new Dictionary<string, string?>(TwoSites) { ["AuthStack:Sites:1:BackendUrl"] = "http://bücher.localhost" };
        await using var web = await TestWebApp.CreateAsync(extraConfig: config);

        var login = await web.Client.GetAsync(
            "http://xn--bcher-kva.localhost/authstack/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.StartsWith("https://test.provider/authorize", login.Headers.Location!.ToString());
    }

    // ── A request on no site ─────────────────────────────────────────────────

    [Fact]
    public async Task A_request_on_no_site_gets_no_link_no_redirect_and_no_provider_start()
    {
        var logs = new CapturingLoggerProvider();
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, extraConfig: TwoSites, logs: logs);
        const string elsewhere = "http://evil.localhost";

        var send = await web.Client.PostAsJsonAsync($"{elsewhere}/authstack/magic-link/send", new { email = "ana@example.com" });
        var login = await web.Client.GetAsync($"{elsewhere}/authstack/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);
        var callback = await web.Client.GetAsync(
            $"{elsewhere}/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(web.CreateTestState())}",
            HttpCompletionOption.ResponseHeadersRead);

        foreach (var response in new[] { send, login, callback })
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(response.Headers.Location);
            var body = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("validation_error", body.GetProperty("error").GetString());
        }
        Assert.Empty(web.EmailSender!.Sent);
        Assert.Contains(logs.Entries, entry =>
            entry.Level == LogLevel.Warning && entry.Text.Contains("http://evil.localhost") && entry.Text.Contains("AuthStackOptions.Sites"));
    }

    [Fact]
    public async Task An_extension_sign_in_on_no_site_gets_no_provider_start()
    {
        const string redirectUri = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/";
        var config = new Dictionary<string, string?>(TwoSites) { ["AuthStack:ExtensionRedirectUris:0"] = redirectUri };
        await using var web = await TestWebApp.CreateAsync(flows: AuthFlows.Web | AuthFlows.Extension, extraConfig: config);
        var challenge = new string('a', 43);

        var connect = await web.Client.GetAsync(
            $"http://evil.localhost/authstack/oauth/ext-connect?provider=test&state={challenge}&redirect_uri={Uri.EscapeDataString(redirectUri)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.BadRequest, connect.StatusCode);
        Assert.Null(connect.Headers.Location);
        var body = await connect.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("validation_error", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_request_on_no_site_counts_no_send_against_the_address()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, extraConfig: TwoSites);

        for (var i = 0; i < 5; i++)
            await web.Client.PostAsJsonAsync("http://evil.localhost/authstack/magic-link/send", new { email = "ana@example.com" });
        var send = await web.Client.PostAsJsonAsync($"{App}/authstack/magic-link/send", new { email = "ana@example.com" });

        Assert.Equal(HttpStatusCode.OK, send.StatusCode);
        Assert.Single(web.EmailSender!.Sent);
    }

    // ── One site, as before ──────────────────────────────────────────────────

    [Fact]
    public async Task An_app_on_one_site_sends_every_request_to_its_configured_frontend_whatever_the_host()
    {
        // The harness's FrontendUrl, http://localhost:5173: one site, so the request's host chooses nothing.
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var send = await web.Client.PostAsJsonAsync("http://other.localhost/authstack/magic-link/send", new { email = "ana@example.com" });
        var login = await web.Client.GetAsync("http://other.localhost/authstack/oauth/login?provider=nope", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.OK, send.StatusCode);
        Assert.StartsWith("http://localhost:5173/auth/callback#token=", TestWebApp.LinkFrom(Assert.Single(web.EmailSender!.Sent).Html));
        Assert.Equal("http://localhost:5173/auth/callback?error=provider_unknown", login.Headers.Location!.ToString());
    }

    // ── Behind a proxy ───────────────────────────────────────────────────────

    [Fact]
    public async Task Behind_a_proxy_a_request_is_on_the_site_its_forwarded_host_names()
    {
        // The site's distribution reaches the backend on an address of its own and names the browser's
        // host in X-Forwarded-Host, which the app's forwarded-headers middleware puts on the request.
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true, extraConfig: TwoSites,
            configureApp: app =>
            {
                var forwarded = new ForwardedHeadersOptions
                {
                    ForwardedHeaders = ForwardedHeaders.XForwardedHost | ForwardedHeaders.XForwardedProto,
                };
                // The test server's requests come from no known proxy: trust them, as an app trusts its own.
                forwarded.KnownIPNetworks.Clear();
                forwarded.KnownProxies.Clear();
                app.UseForwardedHeaders(forwarded);
            });

        using var request = new HttpRequestMessage(HttpMethod.Post, "http://backend.internal/authstack/magic-link/send")
        {
            Content = JsonContent.Create(new { email = "ana@example.com" }),
        };
        request.Headers.Add("X-Forwarded-Host", "vault.localhost");
        request.Headers.Add("X-Forwarded-Proto", "http");
        var response = await web.Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith($"{VaultFrontend}/auth/callback#token=", TestWebApp.LinkFrom(Assert.Single(web.EmailSender!.Sent).Html));
    }

    // ── The admin page ───────────────────────────────────────────────────────

    [Theory]
    [InlineData(App, AppFrontend)]
    [InlineData(Vault, VaultFrontend)]
    // The backend's own address, on no site: the first site's, a link to follow, with nothing logged.
    [InlineData("http://backend.internal", AppFrontend)]
    public async Task The_admin_page_sends_sign_in_to_the_site_it_is_served_on(string address, string frontend)
    {
        var logs = new CapturingLoggerProvider();
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)), extraConfig: TwoSites, logs: logs);

        var html = await web.Client.GetStringAsync($"{address}/authstack/admin");
        var api = await web.Client.GetAsync($"{address}/authstack/admin/api/self");

        Assert.Contains($"frontend-url=\"{frontend}\"", html);
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode);
        Assert.Equal(frontend, (await api.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("signInUrl").GetString());
        Assert.DoesNotContain(logs.Entries, entry => entry.Text.Contains("AuthStackOptions.Sites"));
    }

    [Fact]
    public async Task The_admin_config_lists_the_sites()
    {
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)), extraConfig: TwoSites);
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var config = await web.Client.GetFromJsonAsync<JsonElement>($"{App}/authstack/admin/api/config");

        var sites = config.GetProperty("settings").GetProperty("sites").EnumerateArray()
            .Select(site => (site.GetProperty("backendUrl").GetString(), site.GetProperty("frontendUrl").GetString()));
        Assert.Equal([(App, AppFrontend), (Vault, VaultFrontend)], sites);
    }

    // ── Passkeys ─────────────────────────────────────────────────────────────

    [Fact]
    public async Task Passkey_ceremonies_take_every_sites_frontend_origin()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true, extraConfig: TwoSites);

        using var scope = web.GetServiceScope();
        var origins = scope.ServiceProvider.GetRequiredService<Fido2Configuration>().Origins;

        Assert.Equal(new HashSet<string> { AppFrontend, VaultFrontend }, origins.ToHashSet());
    }

    /// <summary>Signs in by magic link on a site, and returns the destination the sign-in answered with.</summary>
    private static async Task<string?> MagicLinkRedirectAsync(TestWebApp web, string site)
    {
        web.EmailSender!.Sent.Clear();
        await web.Client.PostAsJsonAsync($"{site}/authstack/magic-link/send", new { email = "ana@example.com" });
        var token = TestWebApp.TokenFrom(Assert.Single(web.EmailSender.Sent).Html);
        var verify = await web.Client.PostAsJsonAsync($"{site}/authstack/magic-link/verify", new { token });
        var body = await verify.Content.ReadFromJsonAsync<JsonElement>();
        return body.TryGetProperty("redirectUrl", out var url) && url.ValueKind == JsonValueKind.String ? url.GetString() : null;
    }
}
