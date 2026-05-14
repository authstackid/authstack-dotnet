using System.Net.Http.Json;
using System.Text.Json;
using Codesense.AuthStack.Services;
using Codesense.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace Codesense.AuthStack.Tests.Endpoints;

public class LogoutEndpointTests
{
    private static async Task SignInAsync(TestWebApp web)
    {
        using var scope = web.GetServiceScope();
        var state = scope.ServiceProvider.GetRequiredService<IAuthService>().CreateStateToken("test");

        // Step 1: callback → get nonce
        var callbackResponse = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = callbackResponse.Headers.Location!.ToString();
        var hashIdx = location.IndexOf('#');
        var fragment = location[(hashIdx + 1)..];
        var questionMarkIdx = fragment.IndexOf('?');
        var queryPart = fragment[questionMarkIdx..];
        var qs = System.Web.HttpUtility.ParseQueryString(queryPart);
        var nonce = Uri.UnescapeDataString(qs["nonce"]!);

        // Step 2: exchange nonce — new users must register first
        var exchangeResponse = await web.Client.GetAsync($"/api/v1/auth/exchange?state={Uri.EscapeDataString(nonce)}");
        exchangeResponse.EnsureSuccessStatusCode();
        var tokenJson = await exchangeResponse.Content.ReadFromJsonAsync<JsonElement>();
        var status = tokenJson.GetProperty("status").GetString();

        if (status == "registration_required")
        {
            var registerResponse = await web.Client.PostAsJsonAsync("/api/v1/auth/register",
                new { state = nonce, displayName = "Test User" });
            registerResponse.EnsureSuccessStatusCode();
            // refresh token is set as an HttpOnly cookie; the CookieHandler stores it automatically
        }
    }

    [Fact]
    public async Task Logout_ValidToken_ReturnsNoContent()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        var response = await web.Client.PostAsync("/api/v1/auth/logout", null);

        Assert.Equal(System.Net.HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task Logout_InvalidatesToken()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        await web.Client.PostAsync("/api/v1/auth/logout", null);

        // Refresh after logout should fail — cookie is cleared by logout
        var response = await web.Client.PostAsync("/api/v1/auth/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Logout_UnknownToken_ReturnsNoContent()
    {
        await using var web = await TestWebApp.CreateAsync();

        // Logout with no session is idempotent — no error
        var response = await web.Client.PostAsync("/api/v1/auth/logout", null);

        Assert.Equal(System.Net.HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task Logout_CallsOnSignedOutAsyncHook()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        await web.Client.PostAsync("/api/v1/auth/logout", null);

        Assert.Single(web.Hooks.LogoutCalls);
        Assert.NotEmpty(web.Hooks.LogoutCalls[0].UserId);
        Assert.Equal("test", web.Hooks.LogoutCalls[0].Provider);
    }

    [Fact]
    public async Task Logout_ProviderRevocationThrows_StillDeletesSession()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        // Configure provider to throw on revocation
        web.Provider.RevokeException = new InvalidOperationException("Provider offline");

        // Logout should still succeed despite provider error
        var response = await web.Client.PostAsync("/api/v1/auth/logout", null);

        Assert.Equal(System.Net.HttpStatusCode.NoContent, response.StatusCode);

        // Session was deleted — refresh should fail
        var refreshResponse = await web.Client.PostAsync("/api/v1/auth/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, refreshResponse.StatusCode);
    }
}
