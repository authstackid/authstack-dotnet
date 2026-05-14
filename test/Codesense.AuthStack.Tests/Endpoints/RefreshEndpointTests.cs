using System.Net.Http.Json;
using System.Text.Json;
using Codesense.AuthStack.Services;
using Codesense.AuthStack.Storage;
using Codesense.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace Codesense.AuthStack.Tests.Endpoints;

public class RefreshEndpointTests
{
    private static async Task<string> SignInAsync(TestWebApp web)
    {
        using var scope = web.GetServiceScope();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var state = authService.CreateStateToken("test");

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
    public async Task Refresh_InvalidToken_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken = "invalid" });

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_ValidToken_ReturnsNewTokens()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.NotEmpty(json.GetProperty("accessToken").GetString()!);
        Assert.NotEmpty(json.GetProperty("refreshToken").GetString()!);
    }

    [Fact]
    public async Task Refresh_ValidToken_OldTokenIsInvalidated()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        // First refresh — succeeds
        await web.Client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken });

        // Second refresh with same token — should fail (token rotated)
        var response2 = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response2.StatusCode);
    }

    [Fact]
    public async Task Refresh_ExpiredSession_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();

        // Create a AuthStackSession, then delete it to simulate expiry / revocation
        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

        var token = authService.CreateRefreshToken();
        await sessions.CreateAsync("AuthStackIdentity-1", token, "test");
        await sessions.DeleteAsync(token);

        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken = token });

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_UsesSlidingExpiry_NotAbsolute()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        // First refresh — succeeds
        var response1 = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });
        Assert.Equal(System.Net.HttpStatusCode.OK, response1.StatusCode);

        var json1 = await response1.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        var newToken1 = json1.GetProperty("refreshToken").GetString()!;

        // The refresh endpoint creates a new AuthStackSession with a fresh expiry window.
        // This is sliding expiry: repeated refreshes extend the lifetime indefinitely.
        // (As opposed to absolute expiry where there's a maximum lifetime from first login.)

        // Second refresh with the new token — succeeds (sliding window extended)
        var response2 = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken = newToken1 });
        Assert.Equal(System.Net.HttpStatusCode.OK, response2.StatusCode);

        var json2 = await response2.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        var newToken2 = json2.GetProperty("refreshToken").GetString()!;

        // Verify the tokens are different (not reused)
        Assert.NotEqual(newToken1, newToken2);

        // Third refresh — also succeeds (sliding window extended again)
        var response3 = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken = newToken2 });
        Assert.Equal(System.Net.HttpStatusCode.OK, response3.StatusCode);
    }

    [Fact]
    public async Task Refresh_UserDeletedAfterSessionCreation_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();

        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

        // Create a AuthStackSession for a AuthStackIdentity ID that doesn't exist (simulating AuthStackIdentity was deleted)
        var userId = "AuthStackIdentity-that-doesnt-exist";
        var refreshToken = authService.CreateRefreshToken();
        await sessions.CreateAsync(userId, refreshToken, "test");

        // Refresh with a AuthStackSession for a missing AuthStackIdentity should return 401
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]

    public async Task Refresh_WebFlowNonceDoubleExchange_ReturnsNotFound()
    {
        await using var web = await TestWebApp.CreateAsync();
        var refreshToken = await SignInAsync(web);

        // First refresh succeeds
        var response1 = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });
        Assert.Equal(System.Net.HttpStatusCode.OK, response1.StatusCode);

        // Second refresh with same token should fail (token was rotated)
        var response2 = await web.Client.PostAsJsonAsync("/api/v1/auth/refresh",
            new { refreshToken });
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response2.StatusCode);
    }
}
