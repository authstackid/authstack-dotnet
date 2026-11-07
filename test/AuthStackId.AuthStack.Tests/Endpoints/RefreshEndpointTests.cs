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

    /// <summary>A refused refresh is a 401 whose body names why, so the frontend can tell a session
    /// that ran out from one that was ended.</summary>
    private static async Task AssertRefusedAsync(HttpResponseMessage response, string expectedCode)
    {
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(expectedCode, body.GetProperty("error").GetString());
        Assert.False(string.IsNullOrEmpty(body.GetProperty("message").GetString()));
    }

    [Fact]
    public async Task Refresh_InvalidToken_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync();
        web.SetRefreshToken("not-a-session");
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        await AssertRefusedAsync(response, "sign_in_required");
    }

    [Fact]
    public async Task Refresh_without_a_cookie_answers_sign_in_required()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        await AssertRefusedAsync(response, "sign_in_required");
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
    public async Task Refresh_ValidToken_OldTokenIsForwardedToSuccessorWithinGraceWindow()
    {
        // Default grace window (10s) comfortably covers the time a fast unit test takes between requests.
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);
        var oldToken = web.GetRefreshToken()!;

        // First refresh — rotates to a new token
        await web.Client.PostAsync("/authstack/refresh", null);

        // Restore old token — within the grace window this is forwarded to the successor, not theft.
        web.SetRefreshToken(oldToken);

        var response2 = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(System.Net.HttpStatusCode.OK, response2.StatusCode);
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

        await AssertRefusedAsync(response, "sign_in_required");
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
    public async Task Refresh_TokenReuse_OutsideGraceWindow_CascadesRevocationAndRejectsLegitimateSession()
    {
        // Zero grace window: a replay of an already-rotated cookie is outside it as soon as any time
        // at all has passed, so this exercises the same theft path a stale replay would hit at any
        // window size, deterministically.
        await using var web = await TestWebApp.CreateAsync(rotationGraceSeconds: 0);
        await SignInAsync(web);
        var originalToken = web.GetRefreshToken()!;

        // Legitimate rotation: S1 → S2 (S1 is now a tombstone for the detection window)
        var r1 = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(System.Net.HttpStatusCode.OK, r1.StatusCode);
        var legitimateToken = web.GetRefreshToken()!;

        // Attacker replays the already-rotated S1, outside the (zero-length) grace window
        web.SetRefreshToken(originalToken);
        var reuseResponse = await web.Client.PostAsync("/authstack/refresh", null);

        // Reuse is detected → cascade-revoke → 401
        await AssertRefusedAsync(reuseResponse, "session_revoked");

        // Legitimate session S2 is also revoked: even the real user must re-authenticate
        web.SetRefreshToken(legitimateToken);
        var legitimateResponse = await web.Client.PostAsync("/authstack/refresh", null);
        await AssertRefusedAsync(legitimateResponse, "sign_in_required");
    }

    [Fact]
    public async Task Refresh_ChainPastHopCap_CascadesRevocation()
    {
        // A chain 6 rotations deep — one past FollowRotationChainAsync's 5-hop cap — so replaying the
        // oldest cookie is theft even though every individual hop is well within its own grace window.
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);
        var firstToken = web.GetRefreshToken()!;

        string? latestToken = null;
        for (var i = 0; i < 6; i++)
        {
            var response = await web.Client.PostAsync("/authstack/refresh", null);
            Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
            latestToken = web.GetRefreshToken();
        }

        web.SetRefreshToken(firstToken);
        var replay = await web.Client.PostAsync("/authstack/refresh", null);
        await AssertRefusedAsync(replay, "session_revoked");

        // The cascade revoke takes the live session at the end of the chain too.
        web.SetRefreshToken(latestToken!);
        var latestAfterRevoke = await web.Client.PostAsync("/authstack/refresh", null);
        await AssertRefusedAsync(latestAfterRevoke, "sign_in_required");
    }

    [Fact]
    public async Task Refresh_ConcurrentRequests_BothSucceedAndConvergeOnSameSession()
    {
        // Two simultaneous /refresh calls for the same session must not both create a new session.
        // The first to win the MarkRotatedAsync CAS creates one; the other is forwarded to it within
        // the grace window instead of getting a 401.
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        // Fire both refresh requests concurrently before either can set a new cookie.
        var t1 = web.Client.PostAsync("/authstack/refresh", null);
        var t2 = web.Client.PostAsync("/authstack/refresh", null);
        var responses = await Task.WhenAll(t1, t2);

        Assert.All(responses, r => Assert.Equal(System.Net.HttpStatusCode.OK, r.StatusCode));

        var cookies = responses.Select(ExtractRefreshCookie).ToArray();
        Assert.All(cookies, c => Assert.NotNull(c));
        Assert.Equal(cookies[0], cookies[1]);
    }

    [Fact]
    public async Task Refresh_ThreeWayRace_AllConvergeOnSameSession()
    {
        // Three tabs (or an app tab and two library dashboard tabs) refreshing at once should all end
        // up pointing at the one session the CAS winner created, not two of them signed out.
        await using var web = await TestWebApp.CreateAsync();
        await SignInAsync(web);

        var t1 = web.Client.PostAsync("/authstack/refresh", null);
        var t2 = web.Client.PostAsync("/authstack/refresh", null);
        var t3 = web.Client.PostAsync("/authstack/refresh", null);
        var responses = await Task.WhenAll(t1, t2, t3);

        Assert.All(responses, r => Assert.Equal(System.Net.HttpStatusCode.OK, r.StatusCode));

        var cookies = responses.Select(ExtractRefreshCookie).ToArray();
        Assert.All(cookies, c => Assert.NotNull(c));
        Assert.Single(cookies.Distinct());
    }

    private static string? ExtractRefreshCookie(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var setCookies)
            ? setCookies
                .Select(h => h.Split(';')[0].Trim())
                .FirstOrDefault(h => h.StartsWith("auth_rt=", StringComparison.OrdinalIgnoreCase))
            : null;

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

        await AssertRefusedAsync(response, "sign_in_required");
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

        await AssertRefusedAsync(response, "sign_in_required");
    }

    [Fact]
    public async Task Refresh_LockedUser_ReturnsUnauthorizedAndRevokesAllSessions()
    {
        await using var web = await TestWebApp.CreateAsync();
        string sessionId;

        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();

            await users.CreateAsync(new AuthStackUser
            {
                UserId = "user-locked",
                Email = "locked@example.com",
                Name = "Locked",
                LockedAt = DateTimeOffset.UtcNow.ToString("O"),
            });

            sessionId = authService.CreateRefreshToken();
            await sessions.CreateAsync("user-locked", sessionId, "test", DateTimeOffset.UtcNow.ToString("O"));
        }

        web.SetRefreshToken(sessionId);
        var response = await web.Client.PostAsync("/authstack/refresh", null);

        await AssertRefusedAsync(response, "user_locked");

        using var scope2 = web.GetServiceScope();
        var sessionQuery = scope2.ServiceProvider.GetRequiredService<IAuthStackSessionQuery>();
        Assert.Empty(await sessionQuery.GetActiveSessionsAsync("user-locked"));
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
}
