using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Response details the endpoint contract fixes and that the per-endpoint tests don't
/// look at: field names, absent fields, and the case of a provider's type.</summary>
public class ContractShapeTests
{
    [Fact]
    public async Task Providers_lists_a_type_in_lower_case_whatever_the_configuration_says()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeTestProvider: false,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:github:Type"] = "OAuth",
                ["AuthStack:Providers:github:ClientId"] = "id",
                ["AuthStack:Providers:github:ClientSecret"] = "secret",
            });

        var providers = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");

        var github = Assert.Single(providers.EnumerateArray());
        Assert.Equal("oauth", github.GetProperty("type").GetString());
    }

    [Fact]
    public async Task Exchange_answers_a_pending_registration_with_no_store_every_time()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = web.CreateTestState();
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);

        var first = await web.ExchangeAsync(nonce);
        var second = await web.ExchangeAsync(nonce);

        // The first carries the email and the name; the second only the status. Both must stay out of caches.
        var firstBody = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(firstBody.TryGetProperty("email", out _));
        Assert.Equal("no-store", first.Headers.CacheControl?.ToString());
        Assert.Equal("no-store", second.Headers.CacheControl?.ToString());
    }

    /// <summary>Runs a new user's sign-in to the end and returns the body /register answers.</summary>
    private static async Task<JsonElement> RegisterAsync(TestWebApp web)
    {
        var state = web.CreateTestState();
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);
        await web.ExchangeAsync(nonce);

        var register = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });
        register.EnsureSuccessStatusCode();
        return await register.Content.ReadFromJsonAsync<JsonElement>();
    }

    [Fact]
    public async Task A_sign_in_with_no_redirect_url_leaves_the_field_out_rather_than_sending_null()
    {
        await using var web = await TestWebApp.CreateAsync();

        var body = await RegisterAsync(web);

        Assert.True(body.TryGetProperty("accessToken", out _));
        Assert.False(body.TryGetProperty("redirectUrl", out _));
    }

    [Fact]
    public async Task The_app_s_own_JSON_naming_policy_does_not_rename_a_contract_field()
    {
        // AuthStack runs inside the app's host. An app that writes snake case for its own API must
        // not turn accessToken into access_token for the frontend.
        await using var web = await TestWebApp.CreateAsync(
            services: s => s.Configure<JsonOptions>(o => o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower));

        var body = await RegisterAsync(web);

        Assert.True(body.TryGetProperty("accessToken", out _));
    }

    [Fact]
    public async Task In_cookie_mode_every_sign_in_says_accessTokenInCookie_instead_of_sending_the_token()
    {
        // The contract's AccessTokenDelivery: exactly one of the two, on /register, /refresh and a
        // returning user's /exchange alike. The contract check on every response holds each to it.
        await using var web = await TestWebApp.CreateAsync(
            extraConfig: new Dictionary<string, string?> { ["AuthStack:UseAccessTokenCookie"] = "true" });

        var registered = await RegisterAsync(web);
        var refreshed = await (await web.Client.PostAsync("/authstack/refresh", null)).Content.ReadFromJsonAsync<JsonElement>();

        var state = web.CreateTestState();
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);
        var exchanged = await (await web.ExchangeAsync(nonce)).Content.ReadFromJsonAsync<JsonElement>();

        foreach (var body in new[] { registered, refreshed, exchanged })
        {
            Assert.True(body.GetProperty("accessTokenInCookie").GetBoolean());
            Assert.False(body.TryGetProperty("accessToken", out _));
        }
        Assert.Equal("ok", exchanged.GetProperty("status").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("{}")]
    [InlineData("""{"state":""}""")]
    public async Task Exchange_without_a_state_answers_validation_error(string? json)
    {
        await using var web = await TestWebApp.CreateAsync();
        using var content = json is null ? null : new StringContent(json, System.Text.Encoding.UTF8, "application/json");

        var response = await web.Client.PostAsync("/authstack/exchange", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_error",
            (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Exchange_is_not_offered_to_a_GET_so_a_nonce_never_travels_in_a_query_string()
    {
        await using var web = await TestWebApp.CreateAsync();

        var response = await web.Client.GetAsync("/authstack/exchange?state=anything");

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }
}
