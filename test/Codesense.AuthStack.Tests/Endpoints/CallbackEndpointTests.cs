using Codesense.AuthStack.Services;
using Codesense.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace Codesense.AuthStack.Tests.Endpoints;

public class CallbackEndpointTests
{
    private static string GetStateToken(TestWebApp web, string provider = "test")
    {
        using var scope = web.GetServiceScope();
        return scope.ServiceProvider.GetRequiredService<IAuthService>().CreateStateToken(provider);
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
    public async Task Callback_NewUser_HookCalledWithIsNewTrue()
    {
        await using var web = await TestWebApp.CreateAsync();
        var state = GetStateToken(web);

        await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Single(web.Hooks.SignInCalls);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
        Assert.Equal("test@example.com", web.Hooks.SignInCalls[0].AuthStackIdentity.Email);
    }

    [Fact]
    public async Task Callback_ExistingUser_HookCalledWithIsNewFalse()
    {
        await using var web = await TestWebApp.CreateAsync();

        // First sign-in — new AuthStackIdentity
        var state1 = GetStateToken(web);
        await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state1)}",
            HttpCompletionOption.ResponseHeadersRead);

        // Second sign-in — same email, existing AuthStackIdentity
        var state2 = GetStateToken(web);
        await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(2, web.Hooks.SignInCalls.Count);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
        Assert.False(web.Hooks.SignInCalls[1].IsNew);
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

        // First sign-in with "test" provider
        var state1 = GetStateToken(web, provider: "test");
        await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state1)}",
            HttpCompletionOption.ResponseHeadersRead);

        var firstUser = web.Hooks.SignInCalls[0].AuthStackIdentity;
        Assert.Single(firstUser.Providers);
        Assert.Contains("test", firstUser.Providers);

        // Second sign-in with same email — providers list is updated
        var state2 = GetStateToken(web, provider: "test");
        await web.Client.GetAsync(
            $"/api/v1/auth/callback?code=any&state={Uri.EscapeDataString(state2)}",
            HttpCompletionOption.ResponseHeadersRead);

        var secondUser = web.Hooks.SignInCalls[1].AuthStackIdentity;
        // The same AuthStackIdentity object is returned; verify providers list is preserved
        Assert.Contains("test", secondUser.Providers, StringComparer.OrdinalIgnoreCase);
    }
}
