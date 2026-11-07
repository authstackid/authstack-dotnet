using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.Middleware;

/// <summary>UseAuthStackLockGate() is meant for an app's own pipeline, where HttpContext.User comes
/// from whatever JWT bearer handler the app configured — commonly one that remaps the "sub" claim
/// to ClaimTypes.NameIdentifier (ASP.NET's default inbound claim mapping), not the raw AuthStack
/// access token's own claim name. These tests drive the gate the same way: through a fake auth
/// middleware setting ClaimTypes.NameIdentifier, the case the gate silently no-op'd on before the
/// fallback was added, plus the raw "sub" claim AuthStack's own admin API uses.</summary>
public class UseAuthStackLockGateTests
{
    private static async Task<(HttpClient client, InMemoryUserStore users)> CreateServerAsync(string claimType)
    {
        var users = new InMemoryUserStore();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.None);
        builder.Services.AddMemoryCache();
        builder.Services.AddSingleton<IAuthStackUserStore>(users);

        var app = builder.Build();

        // Stands in for the app's own authentication middleware: reads a test header and sets the
        // claim under whichever name this test is checking.
        app.Use(async (ctx, next) =>
        {
            var uid = ctx.Request.Headers["X-Test-UserId"].ToString();
            if (!string.IsNullOrEmpty(uid))
                ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(claimType, uid)], "test"));
            await next();
        });

        app.UseAuthStackLockGate(TimeSpan.FromMinutes(5));
        app.MapGet("/", () => Results.Ok());

        await app.StartAsync();
        return (app.GetTestServer().CreateClient(), users);
    }

    public static IEnumerable<object[]> ClaimTypes_SubAndNameIdentifier()
    {
        yield return ["sub"];
        yield return [ClaimTypes.NameIdentifier];
    }

    [Theory]
    [MemberData(nameof(ClaimTypes_SubAndNameIdentifier))]
    public async Task LockedUser_Refused401WithUserLocked(string claimType)
    {
        var (client, users) = await CreateServerAsync(claimType);
        await users.CreateAsync(new AuthStackUser
        {
            UserId = "u1", Email = "a@example.com", Name = "A",
            LockedAt = DateTimeOffset.UtcNow.ToString("O"),
        });

        var request = new HttpRequestMessage(HttpMethod.Get, "/");
        request.Headers.Add("X-Test-UserId", "u1");
        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("user_locked", body.GetProperty("error").GetString());
        Assert.Equal("This account has been locked.", body.GetProperty("message").GetString());
    }

    [Theory]
    [MemberData(nameof(ClaimTypes_SubAndNameIdentifier))]
    public async Task UnlockedUser_PassesThrough(string claimType)
    {
        var (client, users) = await CreateServerAsync(claimType);
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });

        var request = new HttpRequestMessage(HttpMethod.Get, "/");
        request.Headers.Add("X-Test-UserId", "u1");
        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task AnonymousRequest_PassesThrough()
    {
        var (client, _) = await CreateServerAsync("sub");

        var response = await client.GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UnknownUser_PassesThrough()
    {
        var (client, _) = await CreateServerAsync("sub");

        var request = new HttpRequestMessage(HttpMethod.Get, "/");
        request.Headers.Add("X-Test-UserId", "does-not-exist");
        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
