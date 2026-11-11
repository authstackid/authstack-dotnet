using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class OAuthConfigurationTests
{
    [Fact]
    public async Task CallbackBaseUrl_Override_IsUsedInRedirect()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AuthStack:JwtSecret"] = "test-secret-must-be-at-least-32-chars!!",
                ["AuthStack:JwtIssuer"] = "test-issuer",
                ["AuthStack:BackendUrl"] = "https://api.example.com",
                ["AuthStack:FrontendUrl"] = "https://app.example.com"
            })
            .Build();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.AddConfiguration(config);

        var testProvider = new TestOAuthProvider();
        builder.Services.AddAuthStack(builder.Configuration)
            .AddInMemoryStores();
        builder.Services.AddSingleton<IAuthStackOAuthProvider>(testProvider);

        var app = builder.Build();
        app.MapOAuthRoutes(prefix: "authstack");
        await app.StartAsync();

        var client = app.GetTestClient();

        using var scope = app.Services.CreateScope();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var csrfRaw = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
        var csrfHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(csrfRaw))).ToLowerInvariant();
        var (state, _) = authService.CreateStateToken("test", csrfHash: csrfHash);

        // GetTestClient() has no cookie jar; set the CSRF binding cookie manually on the request.
        var callbackRequest = new HttpRequestMessage(HttpMethod.Get,
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}");
        callbackRequest.Headers.Add("Cookie", $"{TestWebApp.CsrfCookieNameFor(state)}={csrfRaw}");
        var response = await client.SendAsync(callbackRequest, HttpCompletionOption.ResponseHeadersRead);

        var location = response.Headers.Location?.ToString();
        Assert.NotNull(location);
        // Frontend URL should be used in redirect
        Assert.StartsWith("https://app.example.com", location);

        await app.StopAsync();
        await app.DisposeAsync();
    }

    [Fact]
    public async Task WithHooks_OverridesDefaultNullHooks()
    {
        var hooks = new TestAuthHooks();

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AuthStack:JwtSecret"] = "test-secret-must-be-at-least-32-chars!!",
                ["AuthStack:JwtIssuer"] = "test-issuer",
                ["AuthStack:BackendUrl"] = "http://localhost",
                ["AuthStack:FrontendUrl"] = "http://localhost:5173"
            })
            .Build();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.AddConfiguration(config);

        builder.Services.AddAuthStack(builder.Configuration)
            .AddInMemoryStores()
            .WithHooks<TestAuthHooks>();

        // Override the singleton so we can verify it was called
        builder.Services.AddSingleton<IAuthStackHooks>(hooks);

        var testProvider = new TestOAuthProvider();
        builder.Services.AddSingleton<IAuthStackOAuthProvider>(testProvider);

        var app = builder.Build();
        app.MapOAuthRoutes();
        await app.StartAsync();

        var client = app.GetTestClient();

        using var scope = app.Services.CreateScope();
        var authService = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var csrfRaw2 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
        var csrfHash2 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(csrfRaw2))).ToLowerInvariant();
        var (state, _) = authService.CreateStateToken("test", csrfHash: csrfHash2);

        // GetTestClient() has no cookie jar; set the CSRF binding cookie manually on the request.
        var callbackRequest = new HttpRequestMessage(HttpMethod.Get,
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}");
        callbackRequest.Headers.Add("Cookie", $"{TestWebApp.CsrfCookieNameFor(state)}={csrfRaw2}");
        var callbackResponse = await client.SendAsync(callbackRequest, HttpCompletionOption.ResponseHeadersRead);

        // Extract nonce and complete registration so the hook fires
        var nonce = TestWebApp.NonceFrom(callbackResponse);
        using var register = new HttpRequestMessage(HttpMethod.Post, "/authstack/register")
        {
            Content = JsonContent.Create(new { state = nonce, name = "Test User" }),
        };
        register.Headers.Add("Cookie", $"auth_registration={TestWebApp.RegistrationCookieFrom(callbackResponse)}");
        await client.SendAsync(register);

        // Verify the custom hooks were called
        Assert.Single(hooks.SignInCalls);

        await app.StopAsync();
        await app.DisposeAsync();
    }

    [Fact]
    public void EmailTrust_binds_from_configuration_by_name()
    {
        // The documented example writes these as strings in appsettings.json. If they bound to
        // anything else the startup check would pass on a policy the sign-in path then misreads.
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AuthStack:Providers:microsoft:EmailTrust:0"] = "DomainOwnerVerified",
                ["AuthStack:Providers:microsoft:EmailTrust:1"] = "TenantRestricted"
            })
            .Build();

        var options = new AuthStackOptions();
        config.GetSection(AuthStackOptions.SectionName).Bind(options);

        Assert.Equal(
            [EmailVerification.DomainOwnerVerified, EmailVerification.TenantRestricted],
            options.Providers["microsoft"].EmailTrust);
    }

    [Fact]
    public void JwtAudience_Empty_IsAllowed()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AuthStack:JwtSecret"] = "test-secret-must-be-at-least-32-chars!!",
                ["AuthStack:JwtIssuer"] = "test-issuer",
                ["AuthStack:JwtAudience"] = "",
                ["AuthStack:FrontendUrl"] = "http://localhost:5173"
            })
            .Build();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.AddConfiguration(config);

        builder.Services.AddAuthStack(builder.Configuration)
            .AddInMemoryStores();

        // Should not throw during startup
        var app = builder.Build();
        Assert.NotNull(app);
    }
}
