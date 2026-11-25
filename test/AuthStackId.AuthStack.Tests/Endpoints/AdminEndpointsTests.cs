using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class AdminEndpointsTests
{
    private static async Task SeedUserAsync(TestWebApp web, string userId, string email, string? lockedAt = null)
    {
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = userId,
            Email = email,
            Name = email,
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
            LockedAt = lockedAt,
        });
    }

    [Fact]
    public async Task AdminApi_NoToken_ReturnsUnauthorizedWithSignInUrl()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin/api/self");

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("sign_in_required", body.GetProperty("status").GetString());
        Assert.Equal("http://localhost:5173", body.GetProperty("signInUrl").GetString());
    }

    [Theory]
    [InlineData("/authstack/admin/api/users")]
    [InlineData("/authstack/admin/api/config")]
    public async Task Admin_api_refuses_the_state_token_anyone_gets_from_login(string path)
    {
        // An access check that looks at no claim lets in anyone the API takes as signed in.
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));
        web.UseBearerToken(await web.GetLoginStateTokenAsync());

        var response = await web.Client.GetAsync(path);

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task AdminApi_TokenButAccessCheckFalse_ReturnsForbidden()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(false)));
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/self");

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("forbidden", body.GetProperty("status").GetString());
    }

    [Fact]
    public async Task AdminApi_TokenAndAccessCheckTrue_ReturnsOkWithUserInfo()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/self");

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("admin@example.com", body.GetProperty("email").GetString());
        Assert.Equal("Admin User", body.GetProperty("name").GetString());
    }

    [Fact]
    public async Task Admin_api_refuses_an_admin_locked_by_another_while_their_token_is_valid()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));
        await SeedUserAsync(web, "admin-1", "one@example.com");
        await SeedUserAsync(web, "admin-2", "two@example.com");
        var lockedToken = await web.IssueAdminTokenAsync("admin-1", "one@example.com");

        web.UseBearerToken(await web.IssueAdminTokenAsync("admin-2", "two@example.com"));
        var lockResponse = await web.Client.PostAsJsonAsync(
            "/authstack/admin/api/users/admin-1/lock", new { reason = (string?)null });
        Assert.Equal(System.Net.HttpStatusCode.NoContent, lockResponse.StatusCode);

        web.UseBearerToken(lockedToken);
        var response = await web.Client.GetAsync("/authstack/admin/api/self");

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("user_locked", body.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Admin_api_refuses_a_locked_user_before_asking_AllowAccess()
    {
        var asked = 0;
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ =>
        {
            Interlocked.Increment(ref asked);
            return ValueTask.FromResult(true);
        }));
        await SeedUserAsync(web, "admin-1", "one@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));
        web.UseBearerToken(await web.IssueAdminTokenAsync("admin-1", "one@example.com"));

        var response = await web.Client.GetAsync("/authstack/admin/api/users");

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, asked);
    }

    [Fact]
    public async Task AdminApi_GarbageBearerToken_ReturnsUnauthorized()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));
        web.UseBearerToken("not-a-jwt");

        var response = await web.Client.GetAsync("/authstack/admin/api/self");

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Admin_NothingMapped_WhenAddAdminNeverCalled()
    {
        await using var web = await TestWebApp.CreateAsync(); // no admin: parameter at all

        var response = await web.Client.GetAsync("/authstack/admin");

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Admin_NothingMapped_WhenAllowAccessNeverCalled()
    {
        await using var web = await TestWebApp.CreateAsync(admin: _ => { /* AllowAccess deliberately not called */ });

        var response = await web.Client.GetAsync("/authstack/admin");

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task AdminPage_CarriesTheAppAddressForTheSignInLink()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var html = await web.Client.GetStringAsync("/authstack/admin");

        // The page has no session, so it can't ask the config (behind the admin check) for this.
        Assert.Contains("frontend-url=\"http://localhost:5173\"", html);
        Assert.DoesNotContain("%ADMIN_FRONTEND_URL%", html);
    }

    [Fact]
    public async Task AdminPage_FallsBackToTheBackendAddressWhenThereIsNoFrontendUrl()
    {
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            extraConfig: new Dictionary<string, string?> { ["AuthStack:FrontendUrl"] = "" });

        var html = await web.Client.GetStringAsync("/authstack/admin");

        Assert.Contains("frontend-url=\"http://localhost\"", html);
    }

    [Fact]
    public async Task AdminPage_EncodesTheAppAddressForTheAttribute()
    {
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            extraConfig: new Dictionary<string, string?> { ["AuthStack:FrontendUrl"] = "https://app.example.com/a&b\"c" });

        var html = await web.Client.GetStringAsync("/authstack/admin");

        Assert.Contains("frontend-url=\"https://app.example.com/a&amp;b&quot;c\"", html);
    }

    [Fact]
    public async Task AdminPage_ReturnsOkWithHtml()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin");

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("<admin-app", html);
        // The %ADMIN_BASE% placeholder is filled in with this instance's actual prefix.
        Assert.Contains("<base href=\"/authstack/admin/\">", html);
        // The %ADMIN_VERSION% placeholder is filled in with this build's InformationalVersion — not
        // asserted against a literal value, since a git-checked-out build appends a +sha suffix the
        // SDK derives on its own (see AdminVersion).
        Assert.DoesNotContain("%ADMIN_VERSION%", html);
        Assert.DoesNotContain("%ADMIN_VERSION_PLAIN%", html);
        Assert.Matches("assets/[^\"/]+/admin\\.js", html);
        // <admin-app> reads its own version attribute to show it in the sidebar footer — the same
        // string as the asset paths above, but unescaped: it's an HTML attribute, not a URL, and
        // reusing the URL-escaped form here once turned a git-checkout build's "+sha" into a
        // literal "%2B" on screen.
        var versionAttr = Regex.Match(html, "<admin-app version=\"([^\"]+)\" frontend-url=\"[^\"]*\">");
        Assert.True(versionAttr.Success);
        Assert.DoesNotContain("%", versionAttr.Groups[1].Value);

        // A git-checkout build's "+sha" suffix is shortened to 8 hex chars, not the full 40 —
        // see AdminEndpoints.ShortenGitSha. Only asserted when a build actually carries one (CI
        // may build without SourceRevisionId available).
        var plus = versionAttr.Groups[1].Value.IndexOf('+');
        if (plus >= 0)
            Assert.True(versionAttr.Groups[1].Value.Length - plus - 1 <= 8);
    }

    [Fact]
    public async Task AdminPage_EmptyPrefix_BaseIsNotProtocolRelative()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)), prefix: "");

        var html = await web.Client.GetStringAsync("/admin");

        // "//admin/" would send every asset request to a host named "admin".
        Assert.Contains("<base href=\"/admin/\">", html);
    }

    [Fact]
    public async Task AdminPage_NestedPrefix_BaseFollowsIt()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)), prefix: "/api/auth/");

        var html = await web.Client.GetStringAsync("/api/auth/admin");

        Assert.Contains("<base href=\"/api/auth/admin/\">", html);
    }

    [Fact]
    public async Task AdminPage_IsNeverCached()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin");

        // A stale cached copy would keep pointing at asset URLs a newer release has already
        // replaced — see AdminVersion.
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty);
    }

    [Fact]
    public async Task AdminPage_UnknownDeepPath_ReturnsSamePage()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin/users/some-id/sessions");

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("<admin-app", html);
    }

    [Fact]
    public async Task AdminAssets_JsAndCss_AreServed()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var js = await web.Client.GetAsync("/authstack/admin/assets/0.5.6/admin.js");
        var css = await web.Client.GetAsync("/authstack/admin/assets/0.5.6/admin.css");

        Assert.Equal(System.Net.HttpStatusCode.OK, js.StatusCode);
        Assert.Equal("text/javascript", js.Content.Headers.ContentType?.MediaType);
        Assert.True((await js.Content.ReadAsByteArrayAsync()).Length > 0);

        Assert.Equal(System.Net.HttpStatusCode.OK, css.StatusCode);
        Assert.True((await css.Content.ReadAsByteArrayAsync()).Length > 0);
    }

    [Fact]
    public async Task AdminAssets_VersionSegment_IsIgnoredNotMatchedAgainst()
    {
        // The version in the URL is a cache-buster, never a lookup key — any two versions must
        // serve the identical, current content for the same filename.
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var v1 = await web.Client.GetAsync("/authstack/admin/assets/0.5.6/admin.js");
        var v2 = await web.Client.GetAsync("/authstack/admin/assets/some-other-string/admin.js");

        Assert.Equal(System.Net.HttpStatusCode.OK, v1.StatusCode);
        Assert.Equal(System.Net.HttpStatusCode.OK, v2.StatusCode);
        Assert.Equal(await v1.Content.ReadAsByteArrayAsync(), await v2.Content.ReadAsByteArrayAsync());
    }

    [Fact]
    public async Task AdminAssets_UnknownFile_ReturnsNotFound()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin/assets/0.5.6/does-not-exist.js");

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task AdminAssets_UnknownFile_IsNotCached()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin/assets/0.5.6/does-not-exist.js");

        // Cached for a year at a CDN, a 404 from a deploy still rolling out would outlive the
        // file arriving.
        var cacheControl = response.Headers.CacheControl?.ToString() ?? string.Empty;
        Assert.Contains("no-store", cacheControl);
        Assert.DoesNotContain("immutable", cacheControl);
    }

    [Fact]
    public async Task AdminAssets_AreCacheableForAYear()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin/assets/0.5.6/admin.js");

        var cacheControl = response.Headers.CacheControl?.ToString() ?? string.Empty;
        Assert.Contains("max-age=31536000", cacheControl);
        Assert.Contains("immutable", cacheControl);
    }

    [Fact]
    public async Task AdminPage_HasSecurityHeaders()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

        var response = await web.Client.GetAsync("/authstack/admin");

        Assert.Equal("default-src 'self'; frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
    }

    [Fact]
    public async Task AdminApi_AppsOwnJsonSettings_DoNotChangeWhatThePageReads()
    {
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            services: services => services.Configure<JsonOptions>(options =>
                options.SerializerOptions.PropertyNamingPolicy = new PascalCasePolicy()));
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var self = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/admin/api/self");
        var stats = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/admin/api/stats");

        Assert.Equal("admin@example.com", self.GetProperty("email").GetString());
        Assert.Equal(0, stats.GetProperty("current").GetProperty("signUps").GetInt64());
    }

    [Fact]
    public async Task AdminApi_HasSecurityHeadersAndNoStore()
    {
        await using var web = await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/self");

        Assert.Equal("default-src 'self'; frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty);
    }

    /// <summary>What an app that writes PascalCase JSON would configure.</summary>
    private sealed class PascalCasePolicy : JsonNamingPolicy
    {
        public override string ConvertName(string name) => char.ToUpperInvariant(name[0]) + name[1..];
    }
}
