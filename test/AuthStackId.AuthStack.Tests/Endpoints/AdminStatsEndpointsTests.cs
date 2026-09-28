using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class AdminStatsEndpointsTests
{
    private static async Task<TestWebApp> CreateAllowedAsync() =>
        await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)));

    private static async Task SeedUserAsync(TestWebApp web, string userId, string email, DateTimeOffset createdAt)
    {
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = userId,
            Email = email,
            Name = email,
            CreatedAt = createdAt.ToString("O"),
            LastLoginAt = createdAt.ToString("O"),
        });
    }

    [Fact]
    public async Task GetStats_NoData_ReturnsZeroesAndDoesNotNeedSetup()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal(0, body.GetProperty("allTime").GetProperty("signUps").GetInt64());
        // Nothing to backfill — there are no users at all yet.
        Assert.False(body.GetProperty("needsSetup").GetBoolean());
    }

    [Fact]
    public async Task GetStats_UsersExistButNoStatsRecorded_NeedsSetup()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", DateTimeOffset.UtcNow);

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.True(body.GetProperty("needsSetup").GetBoolean());
    }

    [Fact]
    public async Task GetStats_ReturnsRecordedCounters()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var today = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd");

        using (var scope = web.GetServiceScope())
        {
            var stats = scope.ServiceProvider.GetRequiredService<IAuthStackStatsStore>();
            await stats.RecordActiveUserAsync([today], "u1");
            await stats.RecordActiveUserAsync([today], "u2");
            await stats.IncrementAsync([new StatsCounterUpdate("all-time", "SignUps", 10)]);
        }

        var response = await web.Client.GetAsync($"/authstack/admin/api/stats?period={today}");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        var current = body.GetProperty("current");
        Assert.Equal(2, current.GetProperty("activeUsers").GetInt64());
        Assert.Equal(10, body.GetProperty("allTime").GetProperty("signUps").GetInt64());
    }

    [Fact]
    public async Task GetStats_ReturnsLockedUsersCount()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        using (var scope = web.GetServiceScope())
        {
            var stats = scope.ServiceProvider.GetRequiredService<IAuthStackStatsStore>();
            await stats.IncrementAsync([new StatsCounterUpdate("all-time", "Locked", 3)]);
        }

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        // A live gauge, not split across current/allTime like the flow counters.
        Assert.Equal(3, body.GetProperty("lockedUsers").GetInt64());
    }

    [Fact]
    public async Task RunBackfill_RecomputesLockedCountFromUserRows()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        await SeedUserAsync(web, "u1", "a@example.com", now);
        await SeedUserAsync(web, "u2", "b@example.com", now);
        await SeedUserAsync(web, "u3", "c@example.com", now);

        using (var scope = web.GetServiceScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            var u2 = (await users.GetAsync("u2"))!;
            u2.LockedAt = now.ToString("O");
            await users.SaveAsync(u2);
        }

        // Seed a stale value the way a failed IncrementAsync in LockAsync/UnlockAsync would leave
        // behind — the backfill must overwrite it (SET), not add to it.
        using (var scope = web.GetServiceScope())
        {
            var stats = scope.ServiceProvider.GetRequiredService<IAuthStackStatsStore>();
            await stats.IncrementAsync([new StatsCounterUpdate("all-time", "Locked", 99)]);
        }

        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, body.GetProperty("lockedUsers").GetInt64());
    }

    [Fact]
    public async Task RunBackfill_SeedsActiveUsersFromCurrentLastLoginAt()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        // A LastLoginAt that never went through SignInStatsRecorder — e.g. seeded directly, or
        // recorded before this counter existed — is exactly the gap backfill now closes.
        await SeedUserAsync(web, "u1", "a@example.com", now);

        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        // Backfill must reach every granularity the user's LastLoginAt falls into, not just the
        // narrowest — the same guarantee a real sign-in gives.
        Assert.Equal(1, body.GetProperty("current").GetProperty("activeUsers").GetInt64());
        Assert.Equal(1, body.GetProperty("allTime").GetProperty("activeUsers").GetInt64());
    }

    [Fact]
    public async Task RunBackfill_RunTwice_DoesNotDoubleCountActiveUsers()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", DateTimeOffset.UtcNow);

        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);
        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, body.GetProperty("allTime").GetProperty("activeUsers").GetInt64());
    }

    [Fact]
    public async Task RunBackfill_RebuildsSignUpsFromUserCreatedAt()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        var now = DateTimeOffset.UtcNow;
        await SeedUserAsync(web, "u1", "a@example.com", now.AddYears(-1));
        await SeedUserAsync(web, "u2", "b@example.com", now);
        await SeedUserAsync(web, "u3", "c@example.com", now);

        var response = await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(3, result.GetProperty("usersScanned").GetInt64());

        var stats = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await stats.Content.ReadFromJsonAsync<JsonElement>();
        // All three users ever signed up, regardless of when.
        Assert.Equal(3, body.GetProperty("allTime").GetProperty("signUps").GetInt64());
        // Only the two created "now" fall in today's bucket.
        Assert.Equal(2, body.GetProperty("current").GetProperty("signUps").GetInt64());
        Assert.False(body.GetProperty("needsSetup").GetBoolean());
    }

    [Fact]
    public async Task RunBackfill_RunTwice_IsIdempotent()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        await SeedUserAsync(web, "u1", "a@example.com", DateTimeOffset.UtcNow);

        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);
        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);

        var stats = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await stats.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, body.GetProperty("allTime").GetProperty("signUps").GetInt64());
    }

    [Fact]
    public async Task GetStats_NoToken_ReturnsUnauthorized()
    {
        await using var web = await CreateAllowedAsync();

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
