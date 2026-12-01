using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>Startup refuses a setup that would have to take the backend's own address from the
/// request's Host header: an OAuth provider without BackendUrl. A magic link opens the frontend, so
/// it needs only FrontendUrl.</summary>
public class BackendUrlValidatorTests
{
    private static readonly Dictionary<string, string?> NoBackendUrl = new()
    {
        ["AuthStack:BackendUrl"] = "",
    };

    [Fact]
    public async Task Starts_with_magic_links_and_frontend_url_alone()
    {
        // The link in the email opens the frontend, so there is no backend address for it to anchor.
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false, includeMagicLink: true, extraConfig: NoBackendUrl);

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" }))
            .EnsureSuccessStatusCode();

        Assert.Contains("http://localhost:5173/auth/callback#token=", web.EmailSender!.Sent[0].Html);
    }

    [Fact]
    public async Task Refuses_to_start_with_an_oauth_provider_the_app_registers_and_no_backend_url()
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: true, extraConfig: NoBackendUrl));

        Assert.Contains("AuthStackOptions.BackendUrl must be configured when OAuth or SAML providers are enabled", error.Message);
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

        Assert.Contains("AuthStackOptions.BackendUrl must be configured when OAuth or SAML providers are enabled", error.Message);
    }

    [Fact]
    public async Task Starts_with_passkeys_and_magic_links_and_frontend_url_alone()
    {
        // A passkey ceremony runs in the browser against FrontendUrl's origin and sends no link out,
        // and a magic link opens the frontend, so there is nothing for BackendUrl to anchor.
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false, includePasskeys: true, includeMagicLink: true, extraConfig: NoBackendUrl);

        var providers = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");

        Assert.Contains(providers.EnumerateArray(), p => p.GetProperty("id").GetString() == "passkey");
    }
}
