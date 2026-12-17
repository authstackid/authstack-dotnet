using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>What /providers lists, and that it matches the providers /oauth/login can reach.</summary>
public class ProvidersEndpointTests
{
    private sealed class AppOwnProvider : IAuthStackOAuthProvider
    {
        public string Name => "acme";

        public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null) =>
            "https://acme.example/authorize?state=" + Uri.EscapeDataString(state);

        public Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null, string? codeVerifier = null) =>
            throw new NotSupportedException();

        public Task RevokeTokenAsync(string refreshToken) => Task.CompletedTask;
    }

    private static async Task<List<(string Id, string Type)>> ListAsync(TestWebApp web)
    {
        var providers = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");
        return providers.EnumerateArray()
            .Select(p => (p.GetProperty("id").GetString()!, p.GetProperty("type").GetString()!))
            .ToList();
    }

    [Theory]
    [InlineData("oauth", "its Type is 'oauth'")]
    [InlineData("odic", "its Type is 'odic'")]
    [InlineData(null, "it has no Type")]
    public async Task Startup_refuses_an_entry_with_credentials_that_nothing_serves(string? type, string described)
    {
        var refusal = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeTestProvider: false,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:facebook:Type"] = type,
                ["AuthStack:Providers:facebook:ClientId"] = "id",
                ["AuthStack:Providers:facebook:ClientSecret"] = "secret",
            }));

        var failure = Assert.Single(refusal.Failures);
        Assert.StartsWith("AuthStack:Providers:facebook ", failure);
        Assert.Contains(described, failure);
    }

    [Fact]
    public async Task An_entry_without_credentials_is_skipped_and_not_listed()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:Providers:facebook:Type"] = "oauth" });

        Assert.Empty(await ListAsync(web));
    }

    [Fact]
    public async Task An_entry_for_a_provider_the_app_registered_itself_starts_whatever_the_case_of_its_key()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            services: s => s.AddScoped<IAuthStackOAuthProvider, AppOwnProvider>(),
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:ACME:Type"] = "oauth",
                ["AuthStack:Providers:ACME:ClientId"] = "id",
                ["AuthStack:Providers:ACME:ClientSecret"] = "secret",
            });

        Assert.Equal(("acme", "oauth"), Assert.Single(await ListAsync(web)));
    }

    [Fact]
    public async Task A_provider_the_app_registered_itself_is_listed_and_can_sign_in()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            services: s => s.AddScoped<IAuthStackOAuthProvider, AppOwnProvider>());

        var listed = Assert.Single(await ListAsync(web));
        Assert.Equal(("acme", "oauth"), listed);

        var login = await web.Client.GetAsync("/authstack/oauth/login?provider=acme", HttpCompletionOption.ResponseHeadersRead);
        Assert.StartsWith("https://acme.example/authorize", login.Headers.Location!.ToString());
    }

    [Fact]
    public async Task A_configured_provider_is_listed_by_its_registered_name_and_configured_type()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:github:Type"] = "oauth",
                ["AuthStack:Providers:github:ClientId"] = "id",
                ["AuthStack:Providers:github:ClientSecret"] = "secret",
            });

        Assert.Equal(("github", "oauth"), Assert.Single(await ListAsync(web)));
    }

    [Fact]
    public async Task A_provider_key_written_with_capitals_signs_in_instead_of_taking_every_oauth_route_down()
    {
        // GitHubOAuthProvider looks its entry up as "github". With an ordinal dictionary the key
        // "GitHub" passed validation and registration, and then the constructor threw
        // KeyNotFoundException at the first request that resolved a provider.
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:GitHub:Type"] = "oauth",
                ["AuthStack:Providers:GitHub:ClientId"] = "id",
                ["AuthStack:Providers:GitHub:ClientSecret"] = "secret",
            });

        Assert.Equal(("github", "oauth"), Assert.Single(await ListAsync(web)));

        var login = await web.Client.GetAsync("/authstack/oauth/login?provider=github", HttpCompletionOption.ResponseHeadersRead);
        Assert.StartsWith("https://github.com/login/oauth/authorize", login.Headers.Location!.ToString());
    }
}
