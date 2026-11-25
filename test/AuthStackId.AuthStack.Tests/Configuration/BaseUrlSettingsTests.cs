using System.Net.Http.Json;
using System.Text;
using System.Web;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>BackendUrl and FrontendUrl are joined to the routes AuthStack adds, so a trailing slash is
/// trimmed before anything reads them, and a value that isn't an absolute http or https URL stops
/// startup, as does a BackendUrl with a path.</summary>
public class BaseUrlSettingsTests
{
    private static Dictionary<string, string?> Urls(string? backend = null, string? frontend = null)
    {
        var config = new Dictionary<string, string?>();
        if (backend is not null)
            config["AuthStack:BackendUrl"] = backend;
        if (frontend is not null)
            config["AuthStack:FrontendUrl"] = frontend;
        return config;
    }

    [Theory]
    [InlineData("https://api.example.com/")]
    [InlineData("https://api.example.com//")]
    public async Task Oauth_redirect_uri_is_the_same_with_trailing_slashes_on_backend_url(string backendUrl)
    {
        await using var web = await TestWebApp.CreateAsync(extraConfig: Urls(backend: backendUrl));

        var response = await web.Client.GetAsync(
            "/authstack/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        var query = HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal("https://api.example.com/authstack/oauth/callback", query["redirect_uri"]);
    }

    [Theory]
    [InlineData("https://api.example.com/\n")]
    [InlineData("https://api.example.com/\r\n")]
    [InlineData(" https://api.example.com/ ")]
    public async Task Oauth_redirect_uri_is_the_same_with_whitespace_around_backend_url(string backendUrl)
    {
        // A value from an environment variable or a mounted file often ends in a newline.
        await using var web = await TestWebApp.CreateAsync(extraConfig: Urls(backend: backendUrl));

        var response = await web.Client.GetAsync(
            "/authstack/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        var query = HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal("https://api.example.com/authstack/oauth/callback", query["redirect_uri"]);
    }

    [Theory]
    [InlineData("https://example.com/api")]
    [InlineData("https://example.com/api/")]
    public async Task Refuses_to_start_with_a_path_on_backend_url(string backendUrl)
    {
        // The cookies name the routes' path from the prefix alone, so routes reached under /api
        // would get none of them.
        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => TestWebApp.CreateAsync(extraConfig: Urls(backend: backendUrl)));

        Assert.Contains("AuthStackOptions.BackendUrl 'https://example.com/api' must have no path", error.Message);
    }

    [Theory]
    [InlineData("https://app.example.com/")]
    [InlineData("https://app.example.com//")]
    public async Task Magic_link_url_is_the_same_with_trailing_slashes_on_frontend_url(string frontendUrl)
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true, extraConfig: Urls(frontend: frontendUrl));

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" }))
            .EnsureSuccessStatusCode();

        Assert.Contains("https://app.example.com/auth/callback#token=", Assert.Single(web.EmailSender!.Sent).Html);
    }

    [Theory]
    [InlineData("https://app.example.com/\n")]
    [InlineData(" https://app.example.com/ ")]
    public async Task Magic_link_url_is_the_same_with_whitespace_around_frontend_url(string frontendUrl)
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true, extraConfig: Urls(frontend: frontendUrl));

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" }))
            .EnsureSuccessStatusCode();

        Assert.Contains("https://app.example.com/auth/callback#token=", Assert.Single(web.EmailSender!.Sent).Html);
    }

    [Fact]
    public async Task Magic_link_url_follows_backend_url_when_frontend_url_is_only_whitespace()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true, extraConfig: Urls(backend: "https://api.example.com", frontend: "   "));

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" }))
            .EnsureSuccessStatusCode();

        Assert.Contains("https://api.example.com/auth/callback#token=", Assert.Single(web.EmailSender!.Sent).Html);
    }

    [Fact]
    public async Task Magic_link_url_is_the_same_with_trailing_slashes_on_backend_url_when_frontend_url_is_blank()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true, extraConfig: Urls(backend: "https://api.example.com/", frontend: ""));

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" }))
            .EnsureSuccessStatusCode();

        Assert.Contains("https://api.example.com/auth/callback#token=", Assert.Single(web.EmailSender!.Sent).Html);
    }

    [Theory]
    [InlineData("https://app.example.com/", false, "https://app.example.com/auth/callback?error=provider_unknown")]
    [InlineData("https://app.example.com//", false, "https://app.example.com/auth/callback?error=provider_unknown")]
    [InlineData("https://app.example.com/", true, "https://app.example.com/#/auth/callback?error=provider_unknown")]
    public async Task Frontend_callback_url_is_the_same_with_trailing_slashes_on_frontend_url(
        string frontendUrl, bool useHashCallback, string expected)
    {
        await using var web = await TestWebApp.CreateAsync(
            useHashCallback: useHashCallback, extraConfig: Urls(frontend: frontendUrl));

        var response = await web.Client.GetAsync(
            "/authstack/oauth/login?provider=unknown", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(expected, response.Headers.Location!.ToString());
    }

    [Theory]
    [InlineData("\"https://api.example.com\"", "null", "https://api.example.com", "")]
    [InlineData("null", "\"https://app.example.com/\"", "", "https://app.example.com")]
    public async Task A_json_null_is_an_unset_url(
        string backendJson, string frontendJson, string expectedBackend, string expectedFrontend)
    {
        // A null in an environment-specific appsettings file blanks an inherited value. The JSON goes
        // straight into the host's configuration: TestWebApp chains its own, which drops null values.
        var json = $$"""
            {
              "AuthStack": {
                "JwtSecret": "test-secret-must-be-at-least-32-chars!!",
                "JwtIssuer": "test-issuer",
                "BackendUrl": {{backendJson}},
                "FrontendUrl": {{frontendJson}}
              }
            }
            """;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)));
        builder.Services.AddAuthStack(builder.Configuration).AddInMemoryStores();
        await using var app = builder.Build();

        await app.StartAsync();

        var options = app.Services.GetRequiredService<IOptions<AuthStackOptions>>().Value;
        Assert.Equal(expectedBackend, options.BackendUrl);
        Assert.Equal(expectedFrontend, options.FrontendUrl);
    }

    [Theory]
    [InlineData("BackendUrl", "api.example.com")]
    [InlineData("BackendUrl", "https://api.example.com?x=1")]
    [InlineData("BackendUrl", "/")]
    [InlineData("FrontendUrl", "app.example.com")]
    [InlineData("FrontendUrl", "https://app.example.com/#top")]
    [InlineData("FrontendUrl", "//")]
    public async Task Refuses_to_start_with_a_url_that_is_not_an_absolute_http_or_https_url(string setting, string value)
    {
        var config = new Dictionary<string, string?> { [$"AuthStack:{setting}"] = value };

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(extraConfig: config));

        Assert.Contains($"AuthStackOptions.{setting} '{value}' must", error.Message);
    }
}
