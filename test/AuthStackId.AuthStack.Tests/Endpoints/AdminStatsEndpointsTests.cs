using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class AdminStatsEndpointsTests
{
    private static async Task<TestWebApp> CreateAllowedAsync(Action<IServiceCollection>? services = null) =>
        await TestWebApp.CreateAsync(admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)), services: services);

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

    /// <summary>
    /// The blind spot found live on a deployed stage: every real user predated the created-index GSI,
    /// so ListNewestFirstAsync — what the check above reads — saw none of them and concluded (wrongly)
    /// that there was nothing to set up. Only a check off the base table can tell the difference
    /// between "no users" and "users the index cannot see".
    /// </summary>
    [Fact]
    public async Task GetStats_NoIndexedUsersButBackendReportsUnindexedOnes_StillNeedsSetup()
    {
        await using var web = await CreateAllowedAsync(
            services => services.AddSingleton<IAuthStackUserReindex>(new FakeUserReindex(hasUnindexed: true)));
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.True(body.GetProperty("needsSetup").GetBoolean());
    }

    [Fact]
    public async Task GetStats_BackendReportsNothingUnindexed_DoesNotNeedSetup()
    {
        await using var web = await CreateAllowedAsync(
            services => services.AddSingleton<IAuthStackUserReindex>(new FakeUserReindex(hasUnindexed: false)));
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.False(body.GetProperty("needsSetup").GetBoolean());
    }

    /// <summary>The backend check can mean a table scan, so it is skipped once the cheap check above
    /// already has an answer.</summary>
    [Fact]
    public async Task GetStats_SignUpsAlreadyRecorded_NeverAsksTheBackendCheck()
    {
        var reindex = new FakeUserReindex(hasUnindexed: true);
        await using var web = await CreateAllowedAsync(services => services.AddSingleton<IAuthStackUserReindex>(reindex));
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        using (var scope = web.GetServiceScope())
        {
            var stats = scope.ServiceProvider.GetRequiredService<IAuthStackStatsStore>();
            await stats.IncrementAsync([new StatsCounterUpdate("all-time", "SignUps", 1)]);
        }

        await web.Client.GetAsync("/authstack/admin/api/stats");

        Assert.False(reindex.Asked);
    }

    private sealed class FakeUserReindex(bool hasUnindexed) : IAuthStackUserReindex
    {
        public bool Asked { get; private set; }

        public Task<int> ReindexMissingAsync(CancellationToken ct = default) => Task.FromResult(0);

        public Task<bool> HasUnindexedUsersAsync(CancellationToken ct = default)
        {
            Asked = true;
            return Task.FromResult(hasUnindexed);
        }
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

    // th-TH counts years in the Thai Buddhist calendar, where 2026 is 2569: a day key in it matches no bucket.
    [Theory]
    [InlineData("th-TH")]
    [InlineData("en-US")]
    public async Task GetStats_NoPeriod_TakesTodaysBucketWhateverTheServersCulture(string culture)
    {
        await using var web = await CreateAllowedAsync();
        using var scope = web.GetServiceScope();
        var services = scope.ServiceProvider;
        var before = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        var serverCulture = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = new CultureInfo(culture);
        IResult result;
        try
        {
            result = await AdminStatsEndpoints.GetStats(
                null, services.GetRequiredService<IAuthStackStatsStore>(), services.GetRequiredService<IAuthStackUserQuery>(), services);
        }
        finally
        {
            CultureInfo.CurrentCulture = serverCulture;
        }

        var after = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var value = Assert.IsAssignableFrom<IValueHttpResult>(result).Value;
        var period = JsonSerializer.SerializeToElement(value).GetProperty("period").GetString();
        Assert.Contains(period, new[] { before, after });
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
    public async Task RunBackfill_DoesNotRecordActiveUsers()
    {
        await using var web = await CreateAllowedAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());
        // A LastLoginAt that never went through SignInStatsRecorder. Only a real sign-in counts a
        // user as active: a store may expire its day and week rows, so a scan can't replay them.
        await SeedUserAsync(web, "u1", "a@example.com", DateTimeOffset.UtcNow);

        await web.Client.PostAsync("/authstack/admin/api/setup/backfill", content: null);

        var response = await web.Client.GetAsync("/authstack/admin/api/stats");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, body.GetProperty("current").GetProperty("activeUsers").GetInt64());
        Assert.Equal(0, body.GetProperty("allTime").GetProperty("activeUsers").GetInt64());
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
