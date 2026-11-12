using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class CallbackEndpointTests
{
    private static string GetStateToken(TestWebApp web, string provider = "test")
    {
        // Mirrors what /login does: generate a CSRF raw token, set it as the binding cookie,
        // embed its SHA-256 hash in the signed state JWT.
        using var scope = web.GetServiceScope();
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var csrfRaw = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
        var csrfHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(csrfRaw))).ToLowerInvariant();
        var (state, _) = auth.CreateStateToken(provider, csrfHash: csrfHash);
        web.SetCsrfCookie(state, csrfRaw);
        return state;
    }

    /// <summary>Asserts the callback reported a failure the only way a browser navigation can see:
    /// a redirect to the frontend carrying the code. Returns the location for further assertions.</summary>
    private static string AssertFailureRedirect(HttpResponseMessage response, string expectedCode)
    {
        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith("http://localhost:5173/auth/callback?", location);
        Assert.Contains($"error={expectedCode}", location);
        // A body would render as raw text on the API origin, which is the whole reason for this shape.
        Assert.DoesNotContain("nonce=", location);
        return location;
    }

    private static async Task RegisterUserAsync(TestWebApp web, string name = "Test User")
    {
        // Full registration flow: callback → extract nonce → register
        var state = GetStateToken(web);
        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var nonce = TestWebApp.NonceFrom(callbackResponse);

        await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name });
    }

    [Fact]
    public async Task Callback_InvalidState_RedirectsWithTokenInvalid()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/authstack/oauth/callback?code=abc&state=invalid",
            HttpCompletionOption.ResponseHeadersRead);

        AssertFailureRedirect(response, "token_invalid");
    }

    [Fact]
    public async Task Callback_UnknownProvider_RedirectsWithProviderUnknown()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web, provider: "unknown");

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=abc&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = AssertFailureRedirect(response, "provider_unknown");
        // The name came from the request and names nothing the frontend could offer instead.
        Assert.DoesNotContain("provider=", location);
    }

    [Fact]
    public async Task Callback_ValidRequest_RedirectsToFrontendWithNonce()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location?.ToString();
        Assert.NotNull(location);
        Assert.StartsWith("http://localhost:5173/auth/callback", location);
        Assert.Contains("nonce=", location);
    }

    [Fact]
    public async Task Callback_HashRouting_RedirectsWithHashPrefix()
    {
        await using var web = await TestWebApp.CreateAsync(useHashCallback: true);
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location?.ToString();
        Assert.NotNull(location);
        Assert.StartsWith("http://localhost:5173/#/auth/callback", location);
        Assert.Contains("nonce=", location);
    }

    [Fact]
    public async Task Callback_NewUser_PendsRegistration()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        // No hook called yet — user must confirm registration first
        Assert.Empty(web.Hooks.SignInCalls);

        // Exchange returns registration_required with email
        var nonce = TestWebApp.NonceFrom(callbackResponse);

        var exchangeResponse = await web.ExchangeAsync(nonce);

        Assert.Equal(System.Net.HttpStatusCode.OK, exchangeResponse.StatusCode);
        var json = await exchangeResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("registration_required", json.GetProperty("status").GetString());
        Assert.Equal("test@example.com", json.GetProperty("email").GetString());
    }

    private static async Task<(string Nonce, HttpResponseMessage Callback)> CallbackAsNewUserAsync(TestWebApp web)
    {
        var state = GetStateToken(web);
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        return (TestWebApp.NonceFrom(callback), callback);
    }

    private static async Task<string?> ErrorCodeOfAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString();

    [Fact]
    public async Task Callback_NewUser_SetsTheRegistrationCookie()
    {
        await using var web = await TestWebApp.CreateAsync();
        var (_, newUser) = await CallbackAsNewUserAsync(web);

        var cookie = newUser.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("auth_registration=", StringComparison.Ordinal));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/authstack/", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("max-age=600", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Callback_ReturningUser_SetsNoRegistrationCookie()
    {
        await using var web = await TestWebApp.CreateAsync();
        var (nonce, _) = await CallbackAsNewUserAsync(web);

        // The same person, now registered, signs in again: nothing is pending, so nothing is bound.
        await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });
        var again = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(GetStateToken(web))}",
            HttpCompletionOption.ResponseHeadersRead);
        Assert.False(again.Headers.TryGetValues("Set-Cookie", out var cookies)
            && cookies.Any(c => c.StartsWith("auth_registration=", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Exchange_does_not_hand_over_a_pending_registration_kept_under_the_bare_state()
    {
        // The callback keeps a pending registration under the derived key only. One found under the
        // state itself did not come from the callback, so it is not handed over, cookie or no cookie.
        await using var web = await TestWebApp.CreateAsync();
        using (var scope = web.GetServiceScope())
        {
            var states = scope.ServiceProvider.GetRequiredService<IAuthStackStateStore>();
            await states.SaveRegistrationAsync(
                "bare-state",
                new PendingRegistration("test", new AuthStackUserInfo("seeded@example.com", "Seeded", EmailVerification.VerifiedClaim, "subject-seeded")));
        }

        var response = await web.ExchangeAsync("bare-state");

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeOfAsync(response));
        Assert.DoesNotContain("seeded@example.com", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Exchange_of_a_pending_registration_from_another_browser_is_refused()
    {
        // The state is in a URL fragment, and a URL leaks. Whoever has it but not the cookie learns
        // nothing, not even the address, and does not use the registration up for the person.
        await using var web = await TestWebApp.CreateAsync();
        var (nonce, _) = await CallbackAsNewUserAsync(web);
        using var elsewhere = web.CreateBareClient();

        var stolen = await elsewhere.PostAsJsonAsync("/authstack/exchange", new { state = nonce });

        Assert.Equal(System.Net.HttpStatusCode.NotFound, stolen.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeOfAsync(stolen));
        Assert.DoesNotContain("test@example.com", await stolen.Content.ReadAsStringAsync());

        var own = await web.ExchangeAsync(nonce);
        Assert.Equal("test@example.com", (await own.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("email").GetString());
    }

    [Fact]
    public async Task Register_from_another_browser_is_refused_and_leaves_the_registration_for_its_own()
    {
        await using var web = await TestWebApp.CreateAsync();
        var (nonce, _) = await CallbackAsNewUserAsync(web);
        using var elsewhere = web.CreateBareClient();

        var withoutCookie = await elsewhere.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Mallory" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, withoutCookie.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeOfAsync(withoutCookie));
        Assert.Empty(web.Hooks.SignInCalls);

        var real = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });
        Assert.Equal(System.Net.HttpStatusCode.OK, real.StatusCode);
        Assert.Equal("Test User", Assert.Single(web.Hooks.SignInCalls).user.Name);
    }

    [Fact]
    public async Task Register_with_a_registration_cookie_of_ones_own_is_refused()
    {
        // Someone who signs up themselves holds a cookie of their own, which is not the one that
        // belongs to the state they were handed.
        await using var web = await TestWebApp.CreateAsync();
        var (nonce, _) = await CallbackAsNewUserAsync(web);
        using var elsewhere = web.CreateBareClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/authstack/register")
        {
            Content = JsonContent.Create(new { state = nonce, name = "Mallory" }),
        };
        request.Headers.Add("Cookie", "auth_registration=made-up-by-the-attacker");

        var response = await elsewhere.SendAsync(request);

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeOfAsync(response));
        Assert.Empty(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task Register_ends_the_registration_cookie_with_the_state()
    {
        await using var web = await TestWebApp.CreateAsync();
        var (nonce, _) = await CallbackAsNewUserAsync(web);
        Assert.NotNull(web.GetRegistrationCookie());

        (await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" })).EnsureSuccessStatusCode();

        Assert.Null(web.GetRegistrationCookie());
    }

    [Fact]
    public async Task Exchange_RegistrationRequired_SecondCallOmitsPii()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var nonce = TestWebApp.NonceFrom(callbackResponse);

        // First call returns email+displayName
        var first = await web.ExchangeAsync(nonce);
        var firstJson = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("registration_required", firstJson.GetProperty("status").GetString());
        Assert.Equal("test@example.com", firstJson.GetProperty("email").GetString());

        // Second call must return status only — no PII
        var second = await web.ExchangeAsync(nonce);
        var secondJson = await second.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("registration_required", secondJson.GetProperty("status").GetString());
        Assert.False(secondJson.TryGetProperty("email", out _), "email must not be present after first reveal");
    }

    [Fact]
    public async Task Callback_NewUser_Register_HookCalledWithIsNewTrue()
    {
        await using var web = await TestWebApp.CreateAsync();
        await RegisterUserAsync(web);

        Assert.Single(web.Hooks.SignInCalls);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
        Assert.Equal("test@example.com", web.Hooks.SignInCalls[0].user.Email);
    }

    [Fact]
    public async Task Callback_ExistingUser_HookCalledWithIsNewFalse()
    {
        await using var web = await TestWebApp.CreateAsync();

        // First: register the user
        await RegisterUserAsync(web);

        // Second sign-in — same email, existing user → hook isNew=false
        var state2 = GetStateToken(web);
        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        // Exchange returns ok with tokens for returning user
        var nonce = TestWebApp.NonceFrom(callbackResponse);

        var exchangeResponse = await web.ExchangeAsync(nonce);
        var json = await exchangeResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("ok", json.GetProperty("status").GetString());

        Assert.Equal(2, web.Hooks.SignInCalls.Count);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
        Assert.False(web.Hooks.SignInCalls[1].IsNew);
    }

    [Fact]
    public async Task Callback_ReplayedState_RedirectsWithStateReplayed()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        // First use — valid
        var first = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(System.Net.HttpStatusCode.Redirect, first.StatusCode);

        // Replay the same state JWT — must be rejected
        var second = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        AssertFailureRedirect(second, "state_replayed");
    }

    [Fact]
    public async Task Callback_ProviderThrowsUnexpectedException_RedirectsWithProviderError()
    {
        await using var web = await TestWebApp.CreateAsync();
        web.Provider.ExchangeException = new HttpRequestException("upstream timeout");
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = AssertFailureRedirect(response, "provider_error");
        Assert.DoesNotContain("upstream", location);
    }

    [Fact]
    public async Task Callback_ProviderThrowsInvalidOperationException_RedirectsWithProviderError()
    {
        await using var web = await TestWebApp.CreateAsync();
        web.Provider.ExchangeException = new InvalidOperationException("Invalid authorization code.");
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=invalid&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        // The message names our internals, so it belongs in the log and nowhere else.
        var location = AssertFailureRedirect(response, "provider_error");
        Assert.DoesNotContain("authorization+code", location);
        Assert.DoesNotContain("Invalid%20authorization", location);
    }

    [Fact]
    public async Task Callback_without_a_code_redirects_with_provider_error_and_creates_no_user()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = AssertFailureRedirect(response, "provider_error");
        Assert.Contains("provider=test", location);
        Assert.Empty(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task Callback_cancelled_at_the_provider_redirects_with_provider_denied()
    {
        // A person who cancels at the provider comes back with ?error=access_denied and no code.
        // That was the framework's bodyless 400 on the API origin; it is a sign-in failure like any other.
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?error=access_denied&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = AssertFailureRedirect(response, "provider_denied");
        Assert.Contains("provider=test", location);
        Assert.Empty(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task Callback_with_a_provider_error_other_than_access_denied_redirects_with_provider_error()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?error=temporarily_unavailable&code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        AssertFailureRedirect(response, "provider_error");
        Assert.Empty(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task Callback_without_a_state_redirects_with_token_invalid()
    {
        await using var web = await TestWebApp.CreateAsync();

        var response = await web.Client.GetAsync(
            "/authstack/oauth/callback?error=access_denied", HttpCompletionOption.ResponseHeadersRead);

        var location = AssertFailureRedirect(response, "token_invalid");
        Assert.DoesNotContain("provider=", location);
    }

    [Fact]
    public async Task Callback_ExistingUser_SecondSignInSucceeds()
    {
        await using var web = await TestWebApp.CreateAsync();

        // Register via "test" provider
        await RegisterUserAsync(web, name: "Test User");

        // Second sign-in with same email — should succeed and call the hook again
        var state2 = GetStateToken(web, provider: "test");
        await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(2, web.Hooks.SignInCalls.Count);
        Assert.False(web.Hooks.SignInCalls[1].IsNew);
    }

    [Fact]
    public async Task Callback_LockedUser_RedirectsWithUserLocked()
    {
        await using var web = await TestWebApp.CreateAsync();
        await RegisterUserAsync(web);

        using (var scope = web.GetServiceScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            var user = await users.GetByEmailAsync("test@example.com");
            user!.LockedAt = DateTimeOffset.UtcNow.ToString("O");
            await users.SaveAsync(user);
        }

        var state2 = GetStateToken(web);
        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        AssertFailureRedirect(response, "user_locked");
        // The hook only ever ran at the original registration — the locked sign-in never reaches it.
        Assert.Single(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task Register_RaceCreatedUserIsLocked_ReturnsForbidden()
    {
        // The account didn't exist when /callback ran (a pending registration state was written),
        // but by the time /register runs, a concurrent process has both created and locked it — the
        // same "race: already registered" branch /register uses for an ordinary concurrent sign-up,
        // now landing on a locked row.
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callbackResponse);

        using (var scope = web.GetServiceScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            await users.CreateAsync(new AuthStackUser
            {
                UserId = "concurrent-user",
                Email = "test@example.com",
                Name = "Concurrent",
                CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
                LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
                LockedAt = DateTimeOffset.UtcNow.ToString("O"),
            });
        }

        var response = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("user_locked", json.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Register_MissingState_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/authstack/register",
            new { state = "", name = "Test" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_MissingName_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/authstack/register",
            new { state = "some-state", name = "" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_InvalidState_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/authstack/register",
            new { state = "does-not-exist", name = "Test User" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Callback_MissingCsrfCookie_RedirectsWithCsrfMissing()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);
        web.ClearCsrfCookie(state);

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        AssertFailureRedirect(response, "csrf_missing");
    }

    [Fact]
    public async Task Callback_WrongCsrfCookie_RedirectsWithCsrfInvalid()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);
        // Replace the correct CSRF cookie with a different value
        web.SetCsrfCookie(state, "wrong-csrf-token-value");

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        AssertFailureRedirect(response, "csrf_invalid");
    }

    [Fact]
    public async Task Register_ValidPendingState_ReturnsTokens()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        // Callback — creates pending registration state
        var callbackResponse = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var nonce = TestWebApp.NonceFrom(callbackResponse);

        // Register
        var registerResponse = await web.Client.PostAsJsonAsync("/authstack/register",
            new { state = nonce, name = "Test User" });

        Assert.Equal(System.Net.HttpStatusCode.OK, registerResponse.StatusCode);
        var json = await registerResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.NotEmpty(json.GetProperty("accessToken").GetString()!);
    }

    // ── Refused sign-ins ──────────────────────────────────────────────────────

    private static async Task<HttpResponseMessage> RefuseAsync(TestWebApp web, EmailVerificationException refusal)
    {
        web.Provider.ExchangeException = refusal;
        var state = GetStateToken(web);
        return await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
    }

    [Fact]
    public async Task Refused_sign_in_redirects_to_the_frontend_rather_than_answering_a_body()
    {
        // The callback is reached by a top-level browser navigation, so a JSON body would render
        // as raw text on the API origin with no frontend code able to catch it.
        await using var web = await TestWebApp.CreateAsync();

        var response = await RefuseAsync(web, new EmailVerificationException("test", "email_verified was 'absent'"));

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith("http://localhost:5173/auth/callback?", location);
        Assert.Contains("error=email_unverified", location);
        Assert.Contains("provider=test", location);
    }

    [Fact]
    public async Task Refused_sign_in_never_puts_the_reason_or_a_message_in_the_url()
    {
        await using var web = await TestWebApp.CreateAsync();

        var response = await RefuseAsync(web, new EmailVerificationException(
            "test", "tid '00000000-0000-0000-0000-000000000000' is not the consumer tenant"));

        var location = response.Headers.Location!.ToString();
        Assert.DoesNotContain("tid", location);
        Assert.DoesNotContain("consumer", location);
        Assert.DoesNotContain("message", location);
    }

    [Fact]
    public async Task Refusal_the_person_can_act_on_gets_its_own_code()
    {
        // GitHub's case: a user message means the provider named something they can change, which
        // is the difference between a screen offering a retry and one offering only alternatives.
        await using var web = await TestWebApp.CreateAsync();

        var response = await RefuseAsync(web, new EmailVerificationException(
            "test", "no primary verified address", "Please set a verified primary email."));

        var location = response.Headers.Location!.ToString();
        Assert.Contains("error=email_unverified_action_required", location);
        Assert.DoesNotContain("Please+set", location);
        Assert.DoesNotContain("Please%20set", location);
    }

    [Fact]
    public async Task Refused_sign_in_creates_no_user()
    {
        await using var web = await TestWebApp.CreateAsync();

        await RefuseAsync(web, new EmailVerificationException("test", "email_verified was 'false'"));

        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        Assert.Null(await users.GetByEmailAsync(web.Provider.UserInfo.Email));
    }

    [Fact]
    public async Task Refused_sign_in_uses_the_hash_callback_route_when_configured()
    {
        await using var web = await TestWebApp.CreateAsync(useHashCallback: true);

        var response = await RefuseAsync(web, new EmailVerificationException("test", "email_verified was 'absent'"));

        Assert.Contains("/#/auth/callback?error=email_unverified", response.Headers.Location!.ToString());
    }
}
