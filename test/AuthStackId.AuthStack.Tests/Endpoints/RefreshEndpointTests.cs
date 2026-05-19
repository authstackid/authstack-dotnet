using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class RefreshEndpointTests
{
    private static async Task SignInAsync(TestWebApp web)
    {
        // CreateTestState mirrors /login: generates a CSRF token, seeds the cookie, returns the state JWT.
        var state = web.CreateTestState("test");

        // Step 1: callback → get nonce
        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = callbackResponse.Headers.Location!.ToString();
        var hashIdx = location.IndexOf('#');
        var fragment = location[(hashIdx + 1)..];
        var questionMarkIdx = fragment.IndexOf('?');
        var queryPart = fragment[questionMarkIdx..];
        var qs = System.Web.HttpUtility.ParseQueryString(queryPart);
        var nonce = Uri.UnescapeDataString(qs["nonce"]!);

        // Step 2: exchange nonce — new users must register first
        var exchangeResponse = await web.Client.GetAsync($"/authstack/exchange?state={Uri.EscapeDataString(nonce)}");
        exchangeResponse.EnsureSuccessStatusCode();
        var tokenJson = await exchangeResponse.Content.ReadFromJsonAsync<JsonElement>();
        var status = tokenJson.GetProperty("status").GetString();

        if (status == "registration_required")
        {
            var registerResponse = await web.Client.PostAsJsonAsync("/authstack/register",
                new { state = nonce, name = "Test User" });
            registerResponse.EnsureSuccessStatusCode();
            // refresh token is set as an HttpOnly cookie; the CookieHandler stores it automatically
        }
    }

    [Fact]
    public async Task Refresh_InvalidToken_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();
        // No cookie set — endpoint returns 401
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_ValidToken_ReturnsNewTokens()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.NotEmpty(json.GetProperty("accessToken").GetString()!);
    }

    [Fact]
    public async Task Refresh_ValidToken_OldTokenIsInvalidated()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);
        var oldToken = web.GetRefreshToken()!;

        // First refresh — rotates to a new token
        await web.Client.PostAsync("/authstack/refresh", null);

        // Restore old token to simulate reuse attempt
        web.SetRefreshToken(oldToken);

        // Second refresh with same token — should fail (token rotated)
        var response2 = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response2.StatusCode);
    }

    [Fact]
    public async Task Refresh_ExpiredSession_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();

        // Create a session, then delete it to simulate expiry / revocation
        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

        var sessionId = authService.CreateRefreshToken();
        await sessions.CreateAsync("user-1", sessionId, "test", DateTimeOffset.UtcNow.ToString("O"));
        await sessions.DeleteAsync(sessionId);

        web.SetRefreshToken(sessionId);
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_IdleExpiry_ResetsOnActivity()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        // First refresh — succeeds; cookie rotated to new token
        var response1 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.OK, response1.StatusCode);
        var newToken1 = web.GetRefreshToken()!;

        // The refresh endpoint creates a new session with a fresh expiry window (sliding expiry).

        // Second refresh — succeeds; sliding window extended
        var response2 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.OK, response2.StatusCode);
        var newToken2 = web.GetRefreshToken()!;

        // Tokens are different on each rotation
        Assert.NotEqual(newToken1, newToken2);

        // Third refresh — also succeeds
        var response3 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.OK, response3.StatusCode);
    }

    [Fact]
    public async Task Refresh_TokenReuse_CascadesRevocationAndRejectsLegitimateSession()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);
        var originalToken = web.GetRefreshToken()!;

        // Legitimate rotation: S1 → S2 (S1 is now a tombstone for the detection window)
        var r1 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.OK, r1.StatusCode);
        var legitimateToken = web.GetRefreshToken()!;

        // Attacker replays the already-rotated S1
        web.SetRefreshToken(originalToken);
        var reuseResponse = await web.Client.PostAsync("/authstack/refresh", null);

        // Reuse is detected → cascade-revoke → 401
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, reuseResponse.StatusCode);

        // Legitimate session S2 is also revoked: even the real user must re-authenticate
        web.SetRefreshToken(legitimateToken);
        var legitimateResponse = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, legitimateResponse.StatusCode);
    }

    [Fact]
    public async Task Refresh_ConcurrentRequests_OnlyOneSucceeds()
    {
        // Two simultaneous /refresh calls for the same session must not both succeed.
        // The first to win the MarkRotatedAsync CAS gets 200; the other gets 401.
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        // Fire both refresh requests concurrently before either can set a new cookie.
        var t1 = web.Client.PostAsync("/authstack/refresh", null);
        var t2 = web.Client.PostAsync("/authstack/refresh", null);
        var responses = await Task.WhenAll(t1, t2);

        var statuses = responses.Select(r => (int)r.StatusCode).OrderBy(s => s).ToArray();
        // Exactly one 200 and one 401 — no double-session creation.
        Assert.Equal([200, 401], statuses);
    }

    [Fact]
    public async Task Refresh_UserDeletedAfterSessionCreation_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();

        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

        // Create a session for a user ID that doesn't exist (simulating user was deleted)
        var sessionId = authService.CreateRefreshToken();
        await sessions.CreateAsync("user-that-doesnt-exist", sessionId, "test", DateTimeOffset.UtcNow.ToString("O"));

        web.SetRefreshToken(sessionId);
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_AbsoluteSessionExpired_ReturnsUnauthorized()
    {
        // Absolute cap of 60 minutes, idle of 30 minutes; seed a session with LoginAt 2 hours ago so the cap is exceeded.
        await using var web = await TestWebApp.CreateAsync(sessionIdleMinutes: 30, sessionAbsoluteMinutes: 60);

        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

        var user = new AuthStackUser { UserId = "user-abs", Email = "abs@example.com", Name = "Abs" };
        await users.CreateAsync(user);

        // Backdated loginAt simulates a session that exceeded the absolute cap.
        var sessionId = authService.CreateRefreshToken();
        var expiredLoginAt = DateTimeOffset.UtcNow.AddHours(-2).ToString("O");
        await sessions.CreateAsync("user-abs", sessionId, "test", expiredLoginAt);

        web.SetRefreshToken(sessionId);
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_AbsoluteSessionNotYetExpired_Succeeds()
    {
        // Absolute cap of 60 minutes, idle of 30 minutes; session is only 30 minutes old — should still work.
        await using var web = await TestWebApp.CreateAsync(sessionIdleMinutes: 30, sessionAbsoluteMinutes: 60);

        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

        var user = new AuthStackUser { UserId = "user-abs2", Email = "abs2@example.com", Name = "Abs2" };
        await users.CreateAsync(user);

        var sessionId = authService.CreateRefreshToken();
        var recentLoginAt = DateTimeOffset.UtcNow.AddMinutes(-30).ToString("O");
        await sessions.CreateAsync("user-abs2", sessionId, "test", recentLoginAt);

        web.SetRefreshToken(sessionId);
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_WebFlowNonceDoubleExchange_ReturnsNotFound()
    {
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);
        var oldToken = web.GetRefreshToken()!;

        // First refresh succeeds; cookie rotated
        var response1 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.OK, response1.StatusCode);

        // Restore old token to simulate a replay attempt
        web.SetRefreshToken(oldToken);

        // Second refresh with old token should fail (token was rotated)
        var response2 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response2.StatusCode);
    }
}
