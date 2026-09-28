using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class AdminUsersEndpointsTests
{
    private static async Task<TestWebApp> CreateAllowedAsync() =>
        await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

    private static async Task SeedUserAsync(
        TestWebApp web, string userId, string email, string name, DateTimeOffset createdAt,
        Dictionary<string, ProviderIdentity>? identities = null)
    {
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = userId,
            Email = email,
            Name = name,
            CreatedAt = createdAt.ToString("O"),
            LastLoginAt = createdAt.ToString("O"),
            Identities = identities ?? [],
        });
    }

    [Fact]
    public async Task GetUsers_NoParams_ReturnsNewestFirst()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        await SeedUserAsync(web, "u1", "a@example.com", "A", now.AddMinutes(-2));
        await SeedUserAsync(web, "u2", "b@example.com", "B", now.AddMinutes(-1));
        await SeedUserAsync(web, "u3", "c@example.com", "C", now);

        var response = await web.Client.GetAsync("/authstack/admin/api/users");
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        var ids = body.GetProperty("users").EnumerateArray().Select(u => u.GetProperty("userId").GetString()!).ToArray();
        Assert.Equal(["u3", "u2", "u1"], ids);
    }

    [Fact]
    public async Task GetUsers_UserRow_HasEmailNameCreatedLastSignInAndProviders()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        await SeedUserAsync(web, "u1", "a@example.com", "A", now, new Dictionary<string, ProviderIdentity>
        {
            ["google"] = new ProviderIdentity { Subject = "sub-1", FirstSeenAt = now.ToString("O"), LastSeenAt = now.ToString("O") },
        });

        var response = await web.Client.GetAsync("/authstack/admin/api/users");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var row = body.GetProperty("users")[0];

        Assert.Equal("a@example.com", row.GetProperty("email").GetString());
        Assert.Equal("A", row.GetProperty("name").GetString());
        Assert.False(string.IsNullOrEmpty(row.GetProperty("createdAt").GetString()));
        Assert.False(string.IsNullOrEmpty(row.GetProperty("lastLoginAt").GetString()));
        Assert.Equal(["google"], row.GetProperty("providers").EnumerateArray().Select(p => p.GetString()));
        Assert.Equal(JsonValueKind.Null, row.GetProperty("lockedAt").ValueKind);
    }

    [Fact]
    public async Task GetUsers_LockedUser_UserRowHasLockedAt()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", "A", DateTimeOffset.UtcNow);

        using (var scope = web.GetServiceScope())
        {
            var userAdmin = scope.ServiceProvider.GetRequiredService<IAuthStackUserAdmin>();
            await userAdmin.LockAsync("u1", "admin-1", "fraud");
        }

        var response = await web.Client.GetAsync("/authstack/admin/api/users");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var row = body.GetProperty("users")[0];

        Assert.False(string.IsNullOrEmpty(row.GetProperty("lockedAt").GetString()));
    }

    [Fact]
    public async Task GetUsers_ByExactEmail_ReturnsSingleMatch()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        await SeedUserAsync(web, "u1", "findme@example.com", "Find Me", now);
        await SeedUserAsync(web, "u2", "other@example.com", "Other", now);

        var response = await web.Client.GetAsync("/authstack/admin/api/users?email=FindMe@Example.com");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        var users = body.GetProperty("users").EnumerateArray().ToArray();
        Assert.Single(users);
        Assert.Equal("u1", users[0].GetProperty("userId").GetString());
        Assert.True(body.GetProperty("nextCursor").ValueKind is JsonValueKind.Null);
    }

    [Fact]
    public async Task GetUsers_ByExactUserId_ReturnsSingleMatch()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", "A", DateTimeOffset.UtcNow);

        var response = await web.Client.GetAsync("/authstack/admin/api/users?userId=u1");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        var users = body.GetProperty("users").EnumerateArray().ToArray();
        Assert.Single(users);
        Assert.Equal("a@example.com", users[0].GetProperty("email").GetString());
    }

    [Fact]
    public async Task GetUsers_SearchNoMatch_ReturnsEmptyList()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/users?email=nobody@example.com");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Empty(body.GetProperty("users").EnumerateArray());
    }

    [Fact]
    public async Task GetUser_ReturnsProfileIdentitiesAndActiveSessions()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        await SeedUserAsync(web, "u1", "a@example.com", "A", now, new Dictionary<string, ProviderIdentity>
        {
            ["google"] = new ProviderIdentity { Subject = "sub-1", FirstSeenAt = now.AddDays(-10).ToString("O"), LastSeenAt = now.ToString("O") },
        });

        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            var sessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync("u1", sessionId, "google", now.ToString("O"));
        }

        var response = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal("a@example.com", body.GetProperty("email").GetString());

        var identity = body.GetProperty("identities")[0];
        Assert.Equal("google", identity.GetProperty("provider").GetString());
        Assert.Equal(now.ToString("O"), identity.GetProperty("lastSeenAt").GetString());
        // Never the provider's own subject id either — only what the admin page needs to display.
        Assert.False(identity.TryGetProperty("subject", out _));

        var session = body.GetProperty("sessions")[0];
        Assert.Equal("google", session.GetProperty("provider").GetString());
        Assert.Equal(8, session.GetProperty("fingerprint").GetString()!.Length);
    }

    [Fact]
    public async Task GetUser_SessionFingerprint_IsNeverTheRawSessionId()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", "A", DateTimeOffset.UtcNow);

        string sessionId;
        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            sessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync("u1", sessionId, "google", DateTimeOffset.UtcNow.ToString("O"));
        }

        var response = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var fingerprint = body.GetProperty("sessions")[0].GetProperty("fingerprint").GetString();

        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionId)))[..8].ToLowerInvariant();
        Assert.Equal(expected, fingerprint);
        Assert.NotEqual(sessionId, fingerprint);
        Assert.DoesNotContain(sessionId, body.GetRawText());
    }

    [Fact]
    public async Task GetUser_ExcludesRotatedSessions()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", "A", DateTimeOffset.UtcNow);

        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            var s1 = auth.CreateRefreshToken();
            var s2 = auth.CreateRefreshToken();
            await sessions.CreateAsync("u1", s1, "google", DateTimeOffset.UtcNow.ToString("O"));
            await sessions.MarkRotatedAsync(s1, s2);
        }

        var response = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Empty(body.GetProperty("sessions").EnumerateArray());
    }

    [Fact]
    public async Task GetUser_UnknownId_ReturnsNotFound()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/users/does-not-exist");

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task GetUsers_NoToken_ReturnsUnauthorized()
    {
        await using var web = await CreateAllowedAsync();

        var response = await web.Client.GetAsync("/authstack/admin/api/users");

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
