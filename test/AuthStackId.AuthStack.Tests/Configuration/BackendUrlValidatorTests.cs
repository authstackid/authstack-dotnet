using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>Startup refuses a setup that would have to take the backend's own address from the
/// request's Host header: magic links or an OAuth provider without BackendUrl.</summary>
public class BackendUrlValidatorTests
{
    private static readonly Dictionary<string, string?> NoBackendUrl = new()
    {
        ["AuthStack:BackendUrl"] = "",
    };

    [Fact]
    public async Task Refuses_to_start_with_magic_links_and_no_backend_url()
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: false, includeMagicLink: true, extraConfig: NoBackendUrl));

        Assert.Contains("AuthStackOptions.BackendUrl must be configured when magic links are enabled", error.Message);
        Assert.Contains("never from the request's Host header", error.Message);
    }

    [Fact]
    public async Task Refuses_to_start_with_an_oauth_provider_the_app_registers_and_no_backend_url()
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: true, extraConfig: NoBackendUrl));

        Assert.Contains("AuthStackOptions.BackendUrl must be configured when OAuth providers are enabled", error.Message);
    }

    [Fact]
    public async Task Refuses_to_start_with_an_oauth_provider_from_configuration_and_no_backend_url()
    {
        var config = new Dictionary<string, string?>(NoBackendUrl)
        {
            ["AuthStack:Providers:github:Type"] = "oauth",
            ["AuthStack:Providers:github:ClientId"] = "client-id",
            ["AuthStack:Providers:github:ClientSecret"] = "client-secret",
        };

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: false, extraConfig: config));

        Assert.Contains("AuthStackOptions.BackendUrl must be configured when OAuth providers are enabled", error.Message);
    }

    [Fact]
    public async Task Names_both_flows_when_both_are_enabled()
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: true, includeMagicLink: true, extraConfig: NoBackendUrl));

        Assert.Contains("when magic links and OAuth providers are enabled", error.Message);
    }

    [Fact]
    public async Task Starts_with_passkeys_only_and_frontend_url_alone()
    {
        // A passkey ceremony runs in the browser against FrontendUrl's origin and sends no link out,
        // so there is nothing for BackendUrl to anchor.
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false, includePasskeys: true, extraConfig: NoBackendUrl);

        var providers = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");

        Assert.Equal("passkey", Assert.Single(providers.EnumerateArray()).GetProperty("id").GetString());
    }
}
