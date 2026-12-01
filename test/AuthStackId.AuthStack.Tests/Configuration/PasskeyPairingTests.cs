using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

/// <summary>Startup refuses passkeys as the only way to sign in. A person adds a passkey once signed
/// in, so another method has to be there first: a magic link, or an OAuth or OpenID Connect provider,
/// configured or registered by the app.</summary>
public class PasskeyPairingTests
{
    private const string Refusal =
        "AuthStack passkey needs another sign-in method beside it: add a magic-link entry, or an OAuth, " +
        "OIDC or SAML provider, under AuthStack:Providers.";

    private static async Task<IReadOnlyList<string>> ProviderIdsAsync(TestWebApp web) =>
        (await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers"))
            .EnumerateArray()
            .Select(p => p.GetProperty("id").GetString()!)
            .ToList();

    [Fact]
    public async Task Refuses_to_start_with_passkeys_alone_and_names_the_fix()
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: false, includePasskeys: true));

        Assert.Contains(Refusal, error.Message);
    }

    [Fact]
    public async Task Refuses_to_start_with_a_magic_link_entry_that_sends_nothing()
    {
        // An entry with no FromAddress maps no magic-link route, so it is no way to sign in.
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: false,
            includePasskeys: true,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:Providers:magic-link:TokenTtlMinutes"] = "15" }));

        Assert.Contains(Refusal, error.Message);
    }

    [Fact]
    public async Task Starts_with_passkeys_beside_a_magic_link()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false, includePasskeys: true, includeMagicLink: true);

        Assert.Equal(["magic-link", "passkey"], await ProviderIdsAsync(web));
    }

    [Fact]
    public async Task Starts_with_passkeys_beside_a_configured_oauth_provider()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            includePasskeys: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:github:Type"] = "oauth",
                ["AuthStack:Providers:github:ClientId"] = "client-id",
                ["AuthStack:Providers:github:ClientSecret"] = "client-secret",
            });

        Assert.Equal(["github", "passkey"], await ProviderIdsAsync(web));
    }

    [Fact]
    public async Task Starts_with_passkeys_beside_a_configured_oidc_provider()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            includePasskeys: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:okta:Type"] = "oidc",
                ["AuthStack:Providers:okta:ClientId"] = "client-id",
                ["AuthStack:Providers:okta:ClientSecret"] = "client-secret",
                ["AuthStack:Providers:okta:MetadataAddress"] = "https://okta.example/.well-known/openid-configuration",
            });

        Assert.Equal(["okta", "passkey"], await ProviderIdsAsync(web));
    }

    [Fact]
    public async Task Starts_with_passkeys_beside_a_provider_the_app_registers_itself()
    {
        await using var web = await TestWebApp.CreateAsync(includeTestProvider: true, includePasskeys: true);

        Assert.Contains("passkey", await ProviderIdsAsync(web));
    }
}
