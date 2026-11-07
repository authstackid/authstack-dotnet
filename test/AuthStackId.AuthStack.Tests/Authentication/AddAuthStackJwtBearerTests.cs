using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Authentication;

/// <summary>AddAuthStackJwtBearer() on an app's own route: the access tokens AuthStack issues get
/// through, and nothing else signed with the same secret does.</summary>
public class AddAuthStackJwtBearerTests
{
    private const string ProtectedPath = "/api/me";

    private static Task<TestWebApp> CreateAsync(
        bool accessTokenCookie = false, Action<JwtBearerOptions>? appBearerSetup = null) =>
        TestWebApp.CreateAsync(
            extraConfig: accessTokenCookie
                ? new Dictionary<string, string?> { ["AuthStack:UseAccessTokenCookie"] = "true" }
                : null,
            services: services =>
            {
                services.AddAuthentication().AddAuthStackJwtBearer();
                services.AddAuthorization();
                // After the helper, as an app adds its own: SignalR's docs set OnMessageReceived so.
                if (appBearerSetup is not null)
                    services.Configure(JwtBearerDefaults.AuthenticationScheme, appBearerSetup);
            },
            configureApp: app =>
            {
                app.UseAuthentication();
                app.UseAuthorization();
                app.MapGet(ProtectedPath, (ClaimsPrincipal user) => Results.Ok(new
                {
                    sub = user.FindFirst("sub")?.Value,
                    name = user.Identity?.Name,
                })).RequireAuthorization();
            });

    private static async Task<HttpResponseMessage> GetWithBearerAsync(TestWebApp web, string token)
    {
        using var client = web.CreateBareClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.GetAsync(ProtectedPath);
    }

    [Fact]
    public async Task An_access_token_reaches_the_route_with_the_claims_authstack_gave_it()
    {
        await using var web = await CreateAsync();

        var response = await GetWithBearerAsync(web, await web.IssueAdminTokenAsync("user-1", name: "Ann"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("user-1", body.GetProperty("sub").GetString());
        Assert.Equal("Ann", body.GetProperty("name").GetString());
    }

    [Fact]
    public async Task The_state_token_anyone_gets_from_login_is_refused()
    {
        await using var web = await CreateAsync();

        var response = await GetWithBearerAsync(web, await web.GetLoginStateTokenAsync());

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_token_without_the_access_token_type_is_refused()
    {
        await using var web = await CreateAsync();

        var response = await GetWithBearerAsync(web, TestTokens.SignWithSecret(type: null, new() { ["sub"] = "user-1" }));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_token_that_names_no_user_is_refused()
    {
        await using var web = await CreateAsync();

        var response = await GetWithBearerAsync(web, TestTokens.SignWithSecret("at+jwt", new() { ["email"] = "a@example.com" }));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task With_the_access_token_cookie_the_cookie_is_accepted()
    {
        await using var web = await CreateAsync(accessTokenCookie: true);
        using var client = web.CreateBareClient();
        var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        request.Headers.Add("Cookie", $"auth_at={await web.IssueAdminTokenAsync("user-1")}");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task An_app_handler_for_received_messages_keeps_the_cookie_read()
    {
        await using var web = await CreateAsync(accessTokenCookie: true, appBearerSetup: bearer =>
            bearer.Events.OnMessageReceived = context =>
            {
                context.Response.Headers["X-App-Handler"] = "ran";
                return Task.CompletedTask;
            });
        using var client = web.CreateBareClient();
        var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        request.Headers.Add("Cookie", $"auth_at={await web.IssueAdminTokenAsync("user-1")}");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("ran", Assert.Single(response.Headers.GetValues("X-App-Handler")));
    }

    [Fact]
    public async Task A_token_the_app_handler_finds_wins_over_the_cookie()
    {
        // As SignalR's query-string read does: the app's handler runs after the cookie read, so the
        // token it sets is the one checked.
        string? appToken = null;
        await using var web = await CreateAsync(accessTokenCookie: true, appBearerSetup: bearer =>
            bearer.Events.OnMessageReceived = context =>
            {
                context.Token = appToken;
                return Task.CompletedTask;
            });
        appToken = await web.IssueAdminTokenAsync("user-2");
        using var client = web.CreateBareClient();
        var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        request.Headers.Add("Cookie", $"auth_at={await web.IssueAdminTokenAsync("user-1")}");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("user-2", body.GetProperty("sub").GetString());
    }

    [Fact]
    public async Task App_events_of_its_own_keep_the_check_that_the_token_names_a_user()
    {
        await using var web = await CreateAsync(appBearerSetup: bearer =>
            bearer.Events = new JwtBearerEvents { OnTokenValidated = _ => Task.CompletedTask });

        var response = await GetWithBearerAsync(web, TestTokens.SignWithSecret("at+jwt", new() { ["email"] = "a@example.com" }));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_app_events_subclass_that_skips_base_still_gets_the_cookie_read()
    {
        await using var web = await CreateAsync(accessTokenCookie: true, appBearerSetup: bearer =>
            bearer.Events = new AppEventsSkippingBase());
        using var client = web.CreateBareClient();
        var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        request.Headers.Add("Cookie", $"auth_at={await web.IssueAdminTokenAsync("user-1")}");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("ran", Assert.Single(response.Headers.GetValues("X-App-Handler")));
    }

    [Fact]
    public async Task An_app_events_subclass_that_skips_base_still_gets_the_user_check()
    {
        await using var web = await CreateAsync(appBearerSetup: bearer => bearer.Events = new AppEventsSkippingBase());

        var response = await GetWithBearerAsync(web, TestTokens.SignWithSecret("at+jwt", new() { ["email"] = "a@example.com" }));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Without_the_access_token_cookie_setting_the_cookie_is_ignored()
    {
        await using var web = await CreateAsync();
        using var client = web.CreateBareClient();
        var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        request.Headers.Add("Cookie", $"auth_at={await web.IssueAdminTokenAsync("user-1")}");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>App events that override without calling base, which skips any handler set on
    /// the On* delegates.</summary>
    private sealed class AppEventsSkippingBase : JwtBearerEvents
    {
        public override Task MessageReceived(MessageReceivedContext context)
        {
            context.Response.Headers["X-App-Handler"] = "ran";
            return Task.CompletedTask;
        }

        public override Task TokenValidated(TokenValidatedContext context) => Task.CompletedTask;
    }
}
