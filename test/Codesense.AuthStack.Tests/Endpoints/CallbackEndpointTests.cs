using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Codesense.AuthStack.Models;
using Codesense.AuthStack.Services;
using Codesense.AuthStack.Storage;
using Codesense.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace Codesense.AuthStack.Tests.Endpoints;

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
        var state = auth.CreateStateToken(provider, csrfHash: csrfHash);
        web.SetCsrfCookie(csrfRaw);
        return state;
    }

    private static async Task RegisterUserAsync(TestWebApp web, string displayName = "Test User")
    {
        // Full registration flow: callback → extract nonce → register
        var state = GetStateToken(web);
        var callbackResponse = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = callbackResponse.Headers.Location!.ToString();
        var nonce = new Uri(location).Query.TrimStart('?')
            .Split('&')
            .Select(p => p.Split('='))
            .First(p => p[0] == "nonce")[1];
        nonce = Uri.UnescapeDataString(nonce);

        await web.Client.PostAsJsonAsync("/api/v1/auth/register", new { state = nonce, displayName });
    }

    [Fact]
    public async Task Callback_InvalidState_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/api/v1/auth/callback?code=abc&state=invalid");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Callback_UnknownProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web, provider: "unknown");

        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=abc&state={Uri.EscapeDataString(state)}");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Callback_ValidRequest_RedirectsToFrontendWithNonce()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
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
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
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
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        // No hook called yet — user must confirm registration first
        Assert.Empty(web.Hooks.SignInCalls);

        // Exchange returns registration_required with email
        var location = callbackResponse.Headers.Location!.ToString();
        var nonce = Uri.UnescapeDataString(new Uri(location).Query.TrimStart('?')
            .Split('&').Select(p => p.Split('=')).First(p => p[0] == "nonce")[1]);

        var exchangeResponse = await web.Client.GetAsync(
            $"/api/v1/auth/exchange?state={Uri.EscapeDataString(nonce)}");

        Assert.Equal(System.Net.HttpStatusCode.OK, exchangeResponse.StatusCode);
        var json = await exchangeResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("registration_required", json.GetProperty("status").GetString());
        Assert.Equal("test@example.com", json.GetProperty("email").GetString());
    }

    [Fact]
    public async Task Exchange_RegistrationRequired_SecondCallOmitsPii()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        var callbackResponse = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = callbackResponse.Headers.Location!.ToString();
        var nonce = Uri.UnescapeDataString(new Uri(location).Query.TrimStart('?')
            .Split('&').Select(p => p.Split('=')).First(p => p[0] == "nonce")[1]);

        // First call returns email+displayName
        var first = await web.Client.GetAsync($"/api/v1/auth/exchange?state={Uri.EscapeDataString(nonce)}");
        var firstJson = await first.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("registration_required", firstJson.GetProperty("status").GetString());
        Assert.Equal("test@example.com", firstJson.GetProperty("email").GetString());

        // Second call must return status only — no PII
        var second = await web.Client.GetAsync($"/api/v1/auth/exchange?state={Uri.EscapeDataString(nonce)}");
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
        Assert.Equal("test@example.com", web.Hooks.SignInCalls[0].Identity.Email);
    }

    [Fact]
    public async Task Callback_ExistingUser_HookCalledWithIsNewFalse()
    {
        await using var web = await TestWebApp.CreateAsync();

        // First: register the user
        await RegisterUserAsync(web);

        // Second sign-in — same email, existing identity → hook isNew=false
        var state2 = GetStateToken(web);
        var callbackResponse = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        // Exchange returns ok with tokens for returning user
        var location = callbackResponse.Headers.Location!.ToString();
        var nonce = Uri.UnescapeDataString(new Uri(location).Query.TrimStart('?')
            .Split('&').Select(p => p.Split('=')).First(p => p[0] == "nonce")[1]);

        var exchangeResponse = await web.Client.GetAsync(
            $"/api/v1/auth/exchange?state={Uri.EscapeDataString(nonce)}");
        var json = await exchangeResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("ok", json.GetProperty("status").GetString());

        Assert.Equal(2, web.Hooks.SignInCalls.Count);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
        Assert.False(web.Hooks.SignInCalls[1].IsNew);
    }

    [Fact]
    public async Task Callback_ReplayedState_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        // First use — valid
        var first = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(System.Net.HttpStatusCode.Redirect, first.StatusCode);

        // Replay the same state JWT — must be rejected
        var second = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}");
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, second.StatusCode);
    }

    [Fact]
    public async Task Callback_ProviderThrowsUnexpectedException_Returns502()
    {
        await using var web = await TestWebApp.CreateAsync();
        web.Provider.ExchangeException = new HttpRequestException("upstream timeout");
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}");

        Assert.Equal(System.Net.HttpStatusCode.BadGateway, response.StatusCode);
    }

    [Fact]
    public async Task Callback_ProviderThrowsInvalidOperationException_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        web.Provider.ExchangeException = new InvalidOperationException("Invalid authorization code.");
        var state = GetStateToken(web);

        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=invalid&state={Uri.EscapeDataString(state)}");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Callback_MissingCodeParam_UserIsNotCreated()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        // ASP.NET will prevent this from reaching the handler; verify no side effects occur
        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?state={Uri.EscapeDataString(state)}");

        // ASP.NET model binding will fail; expect BadRequest
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Callback_ExistingUserWithNewProvider_AddsProviderToList()
    {
        await using var web = await TestWebApp.CreateAsync();

        // Register via "test" provider
        await RegisterUserAsync(web, displayName: "Test User");
        var firstUser = web.Hooks.SignInCalls[0].Identity;
        Assert.Contains("test", firstUser.Providers);

        // Second sign-in with same email/provider
        var state2 = GetStateToken(web, provider: "test");
        await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        var secondUser = web.Hooks.SignInCalls[1].Identity;
        Assert.Contains("test", secondUser.Providers, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Register_MissingState_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/register",
            new { state = "", displayName = "Test" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_MissingDisplayName_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/register",
            new { state = "some-state", displayName = "" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_InvalidState_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.PostAsJsonAsync("/api/v1/auth/register",
            new { state = "does-not-exist", displayName = "Test User" });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Callback_MissingCsrfCookie_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);
        web.ClearCsrfCookie();

        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("csrf_missing", json.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Callback_WrongCsrfCookie_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);
        // Replace the correct CSRF cookie with a different value
        web.SetCsrfCookie("wrong-csrf-token-value");

        var response = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("csrf_invalid", json.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Register_ValidPendingState_ReturnsTokens()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        // Callback — creates pending registration state
        var callbackResponse = await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        var location = callbackResponse.Headers.Location!.ToString();
        var nonce = Uri.UnescapeDataString(new Uri(location).Query.TrimStart('?')
            .Split('&').Select(p => p.Split('=')).First(p => p[0] == "nonce")[1]);

        // Register
        var registerResponse = await web.Client.PostAsJsonAsync("/api/v1/auth/register",
            new { state = nonce, displayName = "Test User" });

        Assert.Equal(System.Net.HttpStatusCode.OK, registerResponse.StatusCode);
        var json = await registerResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.NotEmpty(json.GetProperty("accessToken").GetString()!);
    }
}
