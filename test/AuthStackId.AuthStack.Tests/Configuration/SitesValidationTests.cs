using System.Web;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>An app on several sites lists them in AuthStack:Sites, each matched by its backend's origin,
/// so startup refuses a list that couldn't tell two sites apart, and one set beside the one-site
/// FrontendUrl and BackendUrl.</summary>
public class SitesValidationTests
{
    private static Dictionary<string, string?> Sites(params (string? Backend, string? Frontend)[] sites)
    {
        var config = new Dictionary<string, string?> { ["AuthStack:BackendUrl"] = null, ["AuthStack:FrontendUrl"] = null };
        for (var i = 0; i < sites.Length; i++)
        {
            config[$"AuthStack:Sites:{i}:BackendUrl"] = sites[i].Backend;
            config[$"AuthStack:Sites:{i}:FrontendUrl"] = sites[i].Frontend;
        }
        return config;
    }

    private static async Task<string> StartupErrorAsync(Dictionary<string, string?> config)
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(extraConfig: config));
        return error.Message;
    }

    [Fact]
    public async Task Refuses_sites_set_beside_frontend_url()
    {
        var config = Sites(("https://example.com", null), ("https://vault.example.com", null));
        config["AuthStack:FrontendUrl"] = "https://example.com";

        Assert.Contains("Sites is set together with FrontendUrl or BackendUrl", await StartupErrorAsync(config));
    }

    [Fact]
    public async Task Refuses_a_site_without_a_backend_url()
    {
        var message = await StartupErrorAsync(Sites(("https://example.com", null), (null, "https://vault.example.com")));

        Assert.Contains("AuthStackOptions.Sites[1].BackendUrl must be configured", message);
    }

    [Fact]
    public async Task Refuses_two_sites_at_one_backend_origin()
    {
        // The same origin spelled two ways: a request at it couldn't tell the sites apart.
        var message = await StartupErrorAsync(Sites(
            ("https://example.com", "https://example.com"), ("https://EXAMPLE.com:443", "https://vault.example.com")));

        Assert.Contains("Sites[1].BackendUrl is at https://example.com, as Sites[0].BackendUrl is", message);
    }

    [Fact]
    public async Task Refuses_two_sites_at_one_unicode_host_written_two_ways()
    {
        var message = await StartupErrorAsync(Sites(("https://bücher.example", null), ("https://xn--bcher-kva.example", null)));

        Assert.Contains("Sites[1].BackendUrl is at https://xn--bcher-kva.example, as Sites[0].BackendUrl is", message);
    }

    [Theory]
    [InlineData("vault.example.com", "must be an absolute http or https URL")]
    [InlineData("https://vault.example.com/api", "must have no path")]
    [InlineData("https://vault.example.com?x=1", "must not have a query or fragment")]
    public async Task Refuses_a_site_backend_url_that_isnt_an_origin(string backend, string expected)
    {
        var message = await StartupErrorAsync(Sites(("https://example.com", null), (backend, null)));

        Assert.Contains("AuthStackOptions.Sites[1].BackendUrl", message);
        Assert.Contains(expected, message);
    }

    [Fact]
    public async Task Refuses_a_site_frontend_url_that_isnt_a_url()
    {
        var message = await StartupErrorAsync(Sites(("https://example.com", null), ("https://vault.example.com", "vault")));

        Assert.Contains("AuthStackOptions.Sites[1].FrontendUrl 'vault' must be an absolute http or https URL", message);
    }

    [Fact]
    public async Task Trims_a_sites_trailing_slashes_as_it_does_the_one_sites()
    {
        await using var web = await TestWebApp.CreateAsync(
            extraConfig: Sites(("https://example.com/", "https://example.com/"), ("https://vault.example.com//", null)));

        var login = await web.Client.GetAsync(
            "https://vault.example.com/authstack/oauth/login?provider=test", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(
            "https://vault.example.com/authstack/oauth/callback",
            HttpUtility.ParseQueryString(login.Headers.Location!.Query)["redirect_uri"]);
    }

    [Fact]
    public async Task Starts_with_an_oauth_provider_and_sites_alone()
    {
        // Each site has its own BackendUrl, which the provider callback is built from.
        await using var web = await TestWebApp.CreateAsync(
            extraConfig: Sites(("https://example.com", null), ("https://vault.example.com", null)));

        Assert.NotNull(web);
    }
}
