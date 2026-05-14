using System.Net.Http.Json;
using System.Text.Json;
using Codesense.AuthStack.Services;
using Codesense.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace Codesense.AuthStack.Tests.Endpoints;

public class LogoutEndpointTests
{
    private static async Task<string> SignInAsync(TestWebApp web)
    {
        using var scope = web.GetServiceScope();
        var state = scope.ServiceProvider.GetRequiredService<IAuthService>().CreateStateToken("test");

        // Step 1: Call callback to get nonce
        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = response.Headers.Location!.ToString();
        // Extract nonce from URL fragment: http://localhost:5173/#/auth/callback?nonce=abc
        var hashIdx = location.IndexOf('#');
        var fragment = location[(hashIdx + 1)..];
        var questionMarkIdx = fragment.IndexOf('?');
        var queryPart = fragment[questionMarkIdx..];
        var qs = System.Web.HttpUtility.ParseQueryString(queryPart);
        var nonce = Uri.UnescapeDataString(qs["nonce"]!);

        // Step 2: Exchange nonce for tokens
        var exchangeResponse = await web.Client.GetAsync($"/api/v1/auth/exchange?state={Uri.EscapeDataString(nonce)}");
        exchangeResponse.EnsureSuccessStatusCode();
        var tokenJson = await exchangeResponse.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        return tokenJson.GetProperty("refreshToken").GetString()!;
    }

    [Fact]
    public async Task Logout_ValidToken_ReturnsNoContent()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/logout",
            new { refreshToken });

        Assert.Equal(System.Net.HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task Logout_InvalidatesToken()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        await web.Client.PostAsJsonAsync("/api/v1/auth/logout", new { refreshToken });

        // Refresh after logout should fail
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Logout_UnknownToken_ReturnsNoContent()
    {
        await using var web = await TestWebApp.CreateAsync();

        // Logout with unknown token is idempotent — no error
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/logout",
            new { refreshToken = "unknown-token" });

        Assert.Equal(System.Net.HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task Logout_CallsOnSignedOutAsyncHook()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        await web.Client.PostAsJsonAsync("/api/v1/auth/logout", new { refreshToken });

        Assert.Single(web.Hooks.LogoutCalls);
        Assert.NotEmpty(web.Hooks.LogoutCalls[0].UserId);
        Assert.Equal("test", web.Hooks.LogoutCalls[0].Provider);
    }

    [Fact]
    public async Task Logout_ProviderRevocationThrows_StillDeletesSession()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        // Configure provider to throw on revocation
        web.Provider.RevokeException = new InvalidOperationException("Provider offline");

        // Logout should still succeed and delete the AuthStackSession despite provider error
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/logout",
            new { refreshToken });

        Assert.Equal(System.Net.HttpStatusCode.NoContent, response.StatusCode);

        // Verify AuthStackSession was deleted (refresh with same token should fail)
        var refreshResponse = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, refreshResponse.StatusCode);
    }
}
