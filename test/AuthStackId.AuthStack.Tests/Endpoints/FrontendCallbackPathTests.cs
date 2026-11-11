using System.Net;
using System.Net.Http.Json;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Every browser sign-in ends on one frontend route, <c>FrontendCallbackPath</c>: the
/// success and every failure of each navigation endpoint alike.</summary>
public class FrontendCallbackPathTests
{
    private static Task<TestWebApp> CreateAppAsync(string path, bool useHashCallback = false) =>
        TestWebApp.CreateAsync(
            useHashCallback: useHashCallback,
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:FrontendCallbackPath"] = path });

    [Fact]
    public async Task A_sign_in_ends_on_the_configured_route()
    {
        await using var web = await CreateAppAsync("/account/signed-in");
        var state = web.CreateTestState();

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        // The nonce is a secret, so it is in the fragment, which no server receives.
        Assert.StartsWith("http://localhost:5173/account/signed-in#nonce=", response.Headers.Location!.ToString());
    }

    [Theory]
    [InlineData("/authstack/oauth/login?provider=unknown", "provider_unknown")]
    [InlineData("/authstack/oauth/callback", "token_invalid")]
    public async Task Every_failure_ends_on_the_configured_route(string url, string code)
    {
        await using var web = await CreateAppAsync("/account/signed-in");

        var response = await web.Client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal($"http://localhost:5173/account/signed-in?error={code}", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task With_hash_routing_the_route_goes_after_the_hash()
    {
        await using var web = await CreateAppAsync("/account/signed-in", useHashCallback: true);

        var response = await web.Client.GetAsync(
            "/authstack/oauth/login?provider=unknown", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal("http://localhost:5173/#/account/signed-in?error=provider_unknown", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task With_hash_routing_the_nonce_follows_the_question_mark_after_the_hash()
    {
        await using var web = await CreateAppAsync("/account/signed-in", useHashCallback: true);
        var state = web.CreateTestState();

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.StartsWith("http://localhost:5173/#/account/signed-in?nonce=", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task A_magic_link_opens_the_route_with_its_token_in_the_fragment()
    {
        await using var web = await CreateAppAsync("/account/signed-in");

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" })).EnsureSuccessStatusCode();

        var html = Assert.Single(web.EmailSender!.Sent).Html;
        Assert.Contains("http://localhost:5173/account/signed-in#token=", html);
        Assert.DoesNotContain("?token=", html);
    }

    [Fact]
    public async Task With_hash_routing_a_magic_link_opens_the_route_after_the_hash()
    {
        await using var web = await CreateAppAsync("/account/signed-in", useHashCallback: true);

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" })).EnsureSuccessStatusCode();

        Assert.Contains("http://localhost:5173/#/account/signed-in?token=", Assert.Single(web.EmailSender!.Sent).Html);
    }

    [Fact]
    public async Task The_route_is_auth_callback_by_default()
    {
        await using var web = await TestWebApp.CreateAsync();

        var response = await web.Client.GetAsync(
            "/authstack/oauth/login?provider=unknown", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal("http://localhost:5173/auth/callback?error=provider_unknown", response.Headers.Location!.ToString());
    }

    [Theory]
    [InlineData("auth/callback")]
    [InlineData("//evil.example/callback")]
    [InlineData("/auth/callback?from=signin")]
    [InlineData("/auth/callback#done")]
    public async Task Startup_refuses_a_route_that_isnt_a_plain_path(string path)
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => CreateAppAsync(path));

        Assert.Contains(ex.Failures, f => f.Contains("FrontendCallbackPath"));
    }
}
