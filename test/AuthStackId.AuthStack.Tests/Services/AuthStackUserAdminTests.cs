using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Services;

public class AuthStackUserAdminTests
{
    private static (AuthStackUserAdmin admin, InMemoryUserStore users, InMemorySessionStore sessions,
        TestAuthHooks hooks, InMemoryStatsStore stats, InMemoryAuditStore audit)
        CreateSut()
    {
        var users = new InMemoryUserStore();
        var sessions = new InMemorySessionStore(Options.Create(new AuthStackOptions()));
        var hooks = new TestAuthHooks();
        var stats = new InMemoryStatsStore();
        var audit = new InMemoryAuditStore();
        var admin = new AuthStackUserAdmin(users, sessions, hooks, stats, audit, NullLogger<AuthStackUserAdmin>.Instance);
        return (admin, users, sessions, hooks, stats, audit);
    }

    private static async Task<long> LockedCounterAsync(IAuthStackStatsStore stats) =>
        (await stats.GetAsync("all-time")).Counters.GetValueOrDefault("Locked");

    [Fact]
    public async Task LockAsync_SetsLockedFieldsAndDeletesAllSessions()
    {
        var (admin, users, sessions, hooks, _, _) = CreateSut();
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });
        await sessions.CreateAsync("u1", "s1", "google", DateTimeOffset.UtcNow.ToString("O"));
        await sessions.CreateAsync("u1", "s2", "google", DateTimeOffset.UtcNow.ToString("O"));

        var result = await admin.LockAsync("u1", actorId: "admin-1", reason: "fraud report");

        Assert.Equal(UserAdminResult.Success, result);
        var user = await users.GetAsync("u1");
        Assert.NotNull(user!.LockedAt);
        Assert.Equal("admin-1", user.LockedBy);
        Assert.Equal("fraud report", user.LockReason);

        Assert.Null(await sessions.GetAsync("s1"));
        Assert.Null(await sessions.GetAsync("s2"));

        Assert.Single(hooks.LockCalls);
        Assert.Equal(("u1", "admin-1", "fraud report"), hooks.LockCalls[0]);
    }

    [Fact]
    public async Task LockAsync_IncrementsLockedCounter()
    {
        var (admin, users, _, _, stats, _) = CreateSut();
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });
        await users.CreateAsync(new AuthStackUser { UserId = "u2", Email = "b@example.com", Name = "B" });

        await admin.LockAsync("u1", actorId: "admin-1", reason: null);
        Assert.Equal(1, await LockedCounterAsync(stats));

        await admin.LockAsync("u2", actorId: "admin-1", reason: null);
        Assert.Equal(2, await LockedCounterAsync(stats));

        await admin.UnlockAsync("u1", actorId: "admin-1");
        Assert.Equal(1, await LockedCounterAsync(stats));
    }

    [Fact]
    public async Task LockAsync_RecordsAuditEntry()
    {
        var (admin, users, _, _, _, audit) = CreateSut();
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });

        await admin.LockAsync("u1", actorId: "admin-1", reason: "fraud report");

        var entries = await audit.GetForUserAsync("u1");
        var entry = Assert.Single(entries);
        Assert.Equal("admin-1", entry.ActorId);
        Assert.Equal("lock", entry.Action);
        Assert.Equal("fraud report", entry.Detail);
    }

    [Fact]
    public async Task UnlockAsync_RecordsAuditEntry()
    {
        var (admin, users, _, _, _, audit) = CreateSut();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = "u1", Email = "a@example.com", Name = "A",
            LockedAt = DateTimeOffset.UtcNow.ToString("O"), LockedBy = "admin-1",
        });

        await admin.UnlockAsync("u1", actorId: "admin-2");

        var entries = await audit.GetForUserAsync("u1");
        var entry = Assert.Single(entries);
        Assert.Equal("admin-2", entry.ActorId);
        Assert.Equal("unlock", entry.Action);
        Assert.Null(entry.Detail);
    }

    [Fact]
    public async Task LockAsync_CannotLockSelf()
    {
        var (admin, users, _, hooks, stats, audit) = CreateSut();
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });

        var result = await admin.LockAsync("u1", actorId: "u1", reason: null);

        Assert.Equal(UserAdminResult.CannotLockSelf, result);
        var user = await users.GetAsync("u1");
        Assert.Null(user!.LockedAt);
        Assert.Empty(hooks.LockCalls);
        Assert.Equal(0, await LockedCounterAsync(stats));
        Assert.Empty(await audit.GetForUserAsync("u1"));
    }

    [Fact]
    public async Task LockAsync_UnknownUser_ReturnsNotFound()
    {
        var (admin, _, _, _, _, _) = CreateSut();

        var result = await admin.LockAsync("does-not-exist", actorId: "admin-1", reason: null);

        Assert.Equal(UserAdminResult.NotFound, result);
    }

    [Fact]
    public async Task UnlockAsync_ClearsLockedFieldsAndCallsHook()
    {
        var (admin, users, _, hooks, _, _) = CreateSut();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = "u1",
            Email = "a@example.com",
            Name = "A",
            LockedAt = DateTimeOffset.UtcNow.ToString("O"),
            LockedBy = "admin-1",
            LockReason = "fraud report",
        });

        var result = await admin.UnlockAsync("u1", actorId: "admin-2");

        Assert.Equal(UserAdminResult.Success, result);
        var user = await users.GetAsync("u1");
        Assert.Null(user!.LockedAt);
        Assert.Null(user.LockedBy);
        Assert.Null(user.LockReason);

        Assert.Single(hooks.UnlockCalls);
        Assert.Equal(("u1", "admin-2"), hooks.UnlockCalls[0]);
    }

    [Fact]
    public async Task UnlockAsync_UnknownUser_ReturnsNotFound()
    {
        var (admin, _, _, _, _, _) = CreateSut();

        var result = await admin.UnlockAsync("does-not-exist", actorId: "admin-1");

        Assert.Equal(UserAdminResult.NotFound, result);
    }

    [Fact]
    public async Task LockAsync_HookThrows_StillLocksTheUser()
    {
        var users = new InMemoryUserStore();
        var sessions = new InMemorySessionStore(Options.Create(new AuthStackOptions()));
        var stats = new InMemoryStatsStore();
        var audit = new InMemoryAuditStore();
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });
        var admin = new AuthStackUserAdmin(users, sessions, new ThrowingHooks(), stats, audit, NullLogger<AuthStackUserAdmin>.Instance);

        var result = await admin.LockAsync("u1", actorId: "admin-1", reason: null);

        Assert.Equal(UserAdminResult.Success, result);
        Assert.NotNull((await users.GetAsync("u1"))!.LockedAt);
    }

    [Fact]
    public async Task LockAsync_AuditStoreThrows_StillLocksTheUser()
    {
        var users = new InMemoryUserStore();
        var sessions = new InMemorySessionStore(Options.Create(new AuthStackOptions()));
        var stats = new InMemoryStatsStore();
        await users.CreateAsync(new AuthStackUser { UserId = "u1", Email = "a@example.com", Name = "A" });
        var admin = new AuthStackUserAdmin(
            users, sessions, new TestAuthHooks(), stats, new ThrowingAuditStore(), NullLogger<AuthStackUserAdmin>.Instance);

        var result = await admin.LockAsync("u1", actorId: "admin-1", reason: null);

        Assert.Equal(UserAdminResult.Success, result);
        Assert.NotNull((await users.GetAsync("u1"))!.LockedAt);
    }

    private sealed class ThrowingHooks : Hooks.IAuthStackHooks
    {
        public Task<AuthStackResult> OnSignedInAsync(AuthStackUser user, string provider, bool isNew) =>
            Task.FromResult(AuthStackResult.Default());
        public Task OnSignedOutAsync(string userId, string provider) => Task.CompletedTask;
        public Task OnUserLockedAsync(string userId, string lockedBy, string? reason) =>
            throw new InvalidOperationException("audit sink unreachable");
        public Task OnUserUnlockedAsync(string userId, string unlockedBy) =>
            throw new InvalidOperationException("audit sink unreachable");
    }

    private sealed class ThrowingAuditStore : IAuthStackAuditStore
    {
        public Task RecordAsync(AuditEntry entry, CancellationToken ct = default) =>
            throw new InvalidOperationException("audit table unreachable");
        public Task<IReadOnlyList<AuditEntry>> GetForUserAsync(string userId, int limit = 50, CancellationToken ct = default) =>
            throw new InvalidOperationException("audit table unreachable");
    }
}
