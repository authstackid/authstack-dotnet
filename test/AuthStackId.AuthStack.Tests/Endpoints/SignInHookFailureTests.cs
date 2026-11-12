using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>An <c>OnSignedInAsync</c> that throws is logged, and the sign-in goes ahead with the frontend's
/// own destination, on every path: the OAuth callback, the extension flow, <c>/register</c>, the magic
/// link, and passkey sign-up and sign-in.</summary>
public class SignInHookFailureTests
{
    private const string RedirectUri = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/";

    private static async Task<(TestWebApp Web, CapturingLoggerProvider Logs)> CreateAsync(
        bool magicLink = false, bool passkeys = false, bool extension = false)
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");
        var web = await TestWebApp.CreateAsync(
            includeMagicLink: magicLink,
            includePasskeys: passkeys,
            flows: extension ? AuthFlows.Web | AuthFlows.Extension : AuthFlows.Web,
            extraConfig: extension
                ? new Dictionary<string, string?> { ["AuthStack:ExtensionRedirectUris:0"] = RedirectUri }
                : null,
            logs: logs);
        web.Hooks.RedirectTo = "/onboarding";
        web.Hooks.ThrowOnSignedIn = new InvalidOperationException("The app's hook failed.");
        return (web, logs);
    }

    private static async Task SeedAsync(TestWebApp web, string email)
    {
        using var scope = web.GetServiceScope();
        await scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>().CreateAsync(new AuthStackUser
        {
            UserId = Guid.NewGuid().ToString("N"),
            Email = email,
            Name = "Seeded",
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
        });
    }

    private static async Task<HttpResponseMessage> CallbackAsync(TestWebApp web) =>
        await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(web.CreateTestState())}",
            HttpCompletionOption.ResponseHeadersRead);

    /// <summary>The answer hands over tokens, and no destination: the hook that would have chosen one failed.</summary>
    private static async Task AssertSignedInAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.TryGetProperty("accessToken", out _));
        Assert.False(body.TryGetProperty("redirectUrl", out _));
    }

    private static void AssertHookFailureLogged(TestWebApp web, CapturingLoggerProvider logs)
    {
        Assert.Single(web.Hooks.SignInCalls);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Text.Contains("OnSignedInAsync threw"));
    }

    [Fact]
    public async Task A_returning_user_signs_in_through_oauth_when_the_hook_throws()
    {
        var (web, logs) = await CreateAsync();
        await using var _ = web;
        await SeedAsync(web, "test@example.com");

        var nonce = TestWebApp.NonceFrom(await CallbackAsync(web));

        await AssertSignedInAsync(await web.ExchangeAsync(nonce));
        AssertHookFailureLogged(web, logs);
    }

    [Fact]
    public async Task A_new_user_registers_when_the_hook_throws()
    {
        var (web, logs) = await CreateAsync();
        await using var _ = web;
        var nonce = TestWebApp.NonceFrom(await CallbackAsync(web));
        (await web.ExchangeAsync(nonce)).EnsureSuccessStatusCode();

        var register = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });

        await AssertSignedInAsync(register);
        AssertHookFailureLogged(web, logs);
    }

    [Fact]
    public async Task An_extension_signs_in_when_the_hook_throws()
    {
        var (web, logs) = await CreateAsync(extension: true);
        await using var _ = web;
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var connect = await web.Client.GetAsync(
            $"/authstack/oauth/ext-connect?provider=test&state={challenge}&redirect_uri={Uri.EscapeDataString(RedirectUri)}",
            HttpCompletionOption.ResponseHeadersRead);
        var state = System.Web.HttpUtility.ParseQueryString(connect.Headers.Location!.Query)["state"]!;

        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}", HttpCompletionOption.ResponseHeadersRead);

        var nonce = System.Web.HttpUtility.ParseQueryString(callback.Headers.Location!.Query)["nonce"]!;
        var exchange = await web.ExchangeAsync(nonce, verifier);
        await AssertSignedInAsync(exchange);
        AssertHookFailureLogged(web, logs);
    }

    [Fact]
    public async Task A_magic_link_signs_in_when_the_hook_throws()
    {
        var (web, logs) = await CreateAsync(magicLink: true);
        await using var _ = web;
        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" })).EnsureSuccessStatusCode();
        var token = TestWebApp.TokenFrom(web.EmailSender!.Sent[0].Html);

        var verify = await web.Client.PostAsJsonAsync("/authstack/magic-link/verify", new { token });

        await AssertSignedInAsync(verify);
        AssertHookFailureLogged(web, logs);
    }

    [Fact]
    public async Task A_passkey_sign_up_signs_in_when_the_hook_throws()
    {
        var (web, logs) = await CreateAsync(magicLink: true, passkeys: true);
        await using var _ = web;
        using var authenticator = new TestAuthenticator();

        var response = await PasskeyEndpointsTests.RegisterByCodeAsync(web, authenticator, "a@example.com");

        await AssertSignedInAsync(response);
        AssertHookFailureLogged(web, logs);
    }

    [Fact]
    public async Task A_passkey_sign_in_goes_ahead_when_the_hook_throws()
    {
        var (web, logs) = await CreateAsync(magicLink: true, passkeys: true);
        await using var _ = web;
        using var authenticator = new TestAuthenticator();
        web.Hooks.ThrowOnSignedIn = null;
        (await PasskeyEndpointsTests.RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();
        web.Hooks.SignInCalls.Clear();
        web.Hooks.ThrowOnSignedIn = new InvalidOperationException("The app's hook failed.");

        var response = await PasskeyEndpointsTests.SignInAsync(web, authenticator);

        await AssertSignedInAsync(response);
        AssertHookFailureLogged(web, logs);
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
