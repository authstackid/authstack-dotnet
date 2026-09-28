using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The admin API's write endpoints: lock, unlock, sign out everywhere, revoke one session
/// — phase 5 of AuthStack-admin-build.md. GetUsers/GetUser's read-only shape is covered by
/// AdminUsersEndpointsTests.cs.</summary>
public class AdminUserWriteEndpointsTests
{
    private static async Task<TestWebApp> CreateAllowedAsync() =>
        await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

    private static async Task SeedUserAsync(TestWebApp web, string userId, string email)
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
        });
    }

    [Fact]
    public async Task LockUser_SetsLockedFieldsVisibleOnGetUser()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/admin/api/users/u1/lock", new { reason = "reported for abuse" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrEmpty(body.GetProperty("lockedAt").GetString()));
        Assert.Equal("admin-1", body.GetProperty("lockedBy").GetString());
        Assert.Equal("reported for abuse", body.GetProperty("lockReason").GetString());
    }

    [Fact]
    public async Task LockUser_DeletesAllActiveSessions()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");

        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            await sessions.CreateAsync("u1", auth.CreateRefreshToken(), "google", DateTimeOffset.UtcNow.ToString("O"));
        }

        await web.Client.PostAsJsonAsync("/authstack/admin/api/users/u1/lock", new { reason = (string?)null });

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Empty(body.GetProperty("sessions").EnumerateArray());
    }

    [Fact]
    public async Task LockUser_RecordsAuditEntry_VisibleOnGetUser()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");

        await web.Client.PostAsJsonAsync("/authstack/admin/api/users/u1/lock", new { reason = "reported for abuse" });

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        var entry = Assert.Single(body.GetProperty("auditHistory").EnumerateArray());
        Assert.Equal("admin-1", entry.GetProperty("actorId").GetString());
        Assert.Equal("lock", entry.GetProperty("action").GetString());
        Assert.Equal("reported for abuse", entry.GetProperty("detail").GetString());
        Assert.False(string.IsNullOrEmpty(entry.GetProperty("createdAt").GetString()));
    }

    [Fact]
    public async Task UnlockUser_RecordsAuditEntry_VisibleOnGetUser()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");
        await web.Client.PostAsJsonAsync("/authstack/admin/api/users/u1/lock", new { reason = "temp" });

        await web.Client.PostAsync("/authstack/admin/api/users/u1/unlock", content: null);

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        var actions = body.GetProperty("auditHistory").EnumerateArray()
            .Select(e => e.GetProperty("action").GetString() ?? "").ToArray();
        // Newest first.
        Assert.Equal(["unlock", "lock"], actions);
    }

    [Fact]
    public async Task GetUser_NoAdminActionsTaken_ReturnsEmptyAuditHistory()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com");

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Empty(body.GetProperty("auditHistory").EnumerateArray());
    }

    [Fact]
    public async Task LockUser_CannotLockSelf_ReturnsBadRequest()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "u1"));
        await SeedUserAsync(web, "u1", "a@example.com");

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/admin/api/users/u1/lock", new { reason = (string?)null });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("cannot_lock_self", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task LockUser_UnknownUser_ReturnsNotFound()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/admin/api/users/does-not-exist/lock", new { reason = (string?)null });

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task UnlockUser_ClearsLockedFields()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");
        await web.Client.PostAsJsonAsync("/authstack/admin/api/users/u1/lock", new { reason = "temp" });

        var response = await web.Client.PostAsync("/authstack/admin/api/users/u1/unlock", content: null);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("lockedAt").ValueKind is JsonValueKind.Null);
    }

    [Fact]
    public async Task SignOutEverywhere_DeletesAllActiveSessionsWithoutLocking()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com");

        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            await sessions.CreateAsync("u1", auth.CreateRefreshToken(), "google", DateTimeOffset.UtcNow.ToString("O"));
        }

        var response = await web.Client.PostAsync(
            "/authstack/admin/api/users/u1/sessions/sign-out-everywhere", content: null);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Empty(body.GetProperty("sessions").EnumerateArray());
        // Not locked — only the sessions are gone.
        Assert.True(body.GetProperty("lockedAt").ValueKind is JsonValueKind.Null);
    }

    [Fact]
    public async Task SignOutEverywhere_RecordsAuditEntry()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");

        await web.Client.PostAsync("/authstack/admin/api/users/u1/sessions/sign-out-everywhere", content: null);

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        var entry = Assert.Single(body.GetProperty("auditHistory").EnumerateArray());
        Assert.Equal("admin-1", entry.GetProperty("actorId").GetString());
        Assert.Equal("sign_out_everywhere", entry.GetProperty("action").GetString());
    }

    [Fact]
    public async Task RevokeSession_ByFingerprint_DeletesOnlyThatSession()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com");

        string keptSessionId;
        string fingerprintToRevoke;
        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            var s1 = auth.CreateRefreshToken();
            keptSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync("u1", s1, "google", DateTimeOffset.UtcNow.ToString("O"));
            await sessions.CreateAsync("u1", keptSessionId, "github", DateTimeOffset.UtcNow.ToString("O"));
            fingerprintToRevoke = Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(s1)))[..8].ToLowerInvariant();
        }

        var response = await web.Client.DeleteAsync($"/authstack/admin/api/users/u1/sessions/{fingerprintToRevoke}");
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);

        using var scope2 = web.GetServiceScope();
        var sessionQuery = scope2.ServiceProvider.GetRequiredService<IAuthStackSessionQuery>();
        var remaining = await sessionQuery.GetActiveSessionsAsync("u1");
        Assert.Single(remaining);
        Assert.Equal(keptSessionId, remaining[0].SessionId);
    }

    [Fact]
    public async Task RevokeSession_RecordsAuditEntryWithFingerprintAsDetail()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync(userId: "admin-1"));
        await SeedUserAsync(web, "u1", "a@example.com");

        string fingerprint;
        using (var scope = web.GetServiceScope())
        {
            var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
            var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
            var sessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync("u1", sessionId, "google", DateTimeOffset.UtcNow.ToString("O"));
            fingerprint = Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sessionId)))[..8].ToLowerInvariant();
        }

        await web.Client.DeleteAsync($"/authstack/admin/api/users/u1/sessions/{fingerprint}");

        var getResponse = await web.Client.GetAsync("/authstack/admin/api/users/u1");
        var body = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        var entry = Assert.Single(body.GetProperty("auditHistory").EnumerateArray());
        Assert.Equal("admin-1", entry.GetProperty("actorId").GetString());
        Assert.Equal("revoke_session", entry.GetProperty("action").GetString());
        Assert.Equal(fingerprint, entry.GetProperty("detail").GetString());
    }

    [Fact]
    public async Task RevokeSession_UnknownFingerprint_ReturnsNotFound()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com");

        var response = await web.Client.DeleteAsync("/authstack/admin/api/users/u1/sessions/deadbeef");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task WriteEndpoints_NoToken_ReturnUnauthorized()
    {
        await using var web = await CreateAllowedAsync();

        Assert.Equal(HttpStatusCode.Unauthorized,
            (await web.Client.PostAsJsonAsync("/authstack/admin/api/users/u1/lock", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await web.Client.PostAsync("/authstack/admin/api/users/u1/unlock", content: null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await web.Client.PostAsync("/authstack/admin/api/users/u1/sessions/sign-out-everywhere", content: null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await web.Client.DeleteAsync("/authstack/admin/api/users/u1/sessions/deadbeef")).StatusCode);
    }
}
