using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCoreUserStoreTests : IDisposable
{
    public sealed class Sqlite() : EfCoreUserStoreTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreUserStoreTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreUserStoreTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;
    private readonly EfCoreUserStore _sut;

    private EfCoreUserStoreTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        _sut = new EfCoreUserStore(_db.Factory);
    }

    public void Dispose() => _db.Dispose();

    [SkippableFact]
    public async Task GetAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.GetAsync("unknown");
        Assert.Null(result);
    }

    [SkippableFact]
    public async Task SaveAndGetAsync_ReturnsUser()
    {
        var user = MakeUser("u1", "test@example.com");
        await _sut.SaveAsync(user);
        var result = await _sut.GetAsync("u1");
        Assert.NotNull(result);
        Assert.Equal("u1", result.UserId);
        Assert.Equal("test@example.com", result.Email);
    }

    [SkippableFact]
    public async Task GetByEmailAsync_CaseInsensitive_ReturnsUser()
    {
        await _sut.SaveAsync(MakeUser("u1", "Test@Example.COM"));
        var result = await _sut.GetByEmailAsync("test@example.com");
        Assert.NotNull(result);
        Assert.Equal("u1", result.UserId);
    }

    [SkippableFact]
    public async Task SaveAsync_OverwritesExisting()
    {
        var user = MakeUser("u1", "test@example.com");
        await _sut.SaveAsync(user);
        user.Name = "Updated Name";
        await _sut.SaveAsync(user);
        var result = await _sut.GetAsync("u1");
        Assert.Equal("Updated Name", result!.Name);
    }

    [SkippableFact]
    public async Task SaveAsync_LockedFields_RoundTrip()
    {
        var user = MakeUser("u1", "test@example.com");
        await _sut.SaveAsync(user);

        user.LockedAt = "2026-09-27T00:00:00.0000000+00:00";
        user.LockedBy = "admin-1";
        user.LockReason = "fraud report";
        await _sut.SaveAsync(user);

        var locked = await _sut.GetAsync("u1");
        Assert.Equal("2026-09-27T00:00:00.0000000+00:00", locked!.LockedAt);
        Assert.Equal("admin-1", locked.LockedBy);
        Assert.Equal("fraud report", locked.LockReason);

        // Unlock clears all three — SaveAsync must not leave a stale value behind.
        locked.LockedAt = null;
        locked.LockedBy = null;
        locked.LockReason = null;
        await _sut.SaveAsync(locked);

        var unlocked = await _sut.GetAsync("u1");
        Assert.Null(unlocked!.LockedAt);
        Assert.Null(unlocked.LockedBy);
        Assert.Null(unlocked.LockReason);
    }

    [SkippableFact]
    public async Task CreateAsync_NewUser_ReturnsUser()
    {
        var user = MakeUser("u1", "test@example.com");
        var result = await _sut.CreateAsync(user);
        Assert.Equal("u1", result.UserId);
        Assert.Equal("test@example.com", result.Email);
    }

    [SkippableFact]
    public async Task CreateAsync_DuplicateEmail_Throws()
    {
        await _sut.CreateAsync(MakeUser("u1", "test@example.com"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sut.CreateAsync(MakeUser("u2", "test@example.com")));
    }

    [SkippableFact]
    public async Task CreateAsync_DuplicateEmail_CaseInsensitive_Throws()
    {
        await _sut.CreateAsync(MakeUser("u1", "Test@Example.com"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sut.CreateAsync(MakeUser("u2", "test@example.com")));
    }

    [SkippableFact]
    public async Task ListNewestFirstAsync_ReturnsNewestFirst()
    {
        var now = DateTimeOffset.UtcNow;
        await _sut.SaveAsync(MakeUserAt("u1", "a@example.com", now.AddMinutes(-2)));
        await _sut.SaveAsync(MakeUserAt("u2", "b@example.com", now.AddMinutes(-1)));
        await _sut.SaveAsync(MakeUserAt("u3", "c@example.com", now));

        var page = await _sut.ListNewestFirstAsync(cursor: null);

        Assert.Equal(["u3", "u2", "u1"], page.Users.Select(u => u.UserId));
        Assert.Null(page.NextCursor);
    }

    [SkippableFact]
    public async Task ListNewestFirstAsync_PageSize_SetsNextCursor()
    {
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < 3; i++)
            await _sut.SaveAsync(MakeUserAt($"u{i}", $"u{i}@example.com", now.AddMinutes(i)));

        var page1 = await _sut.ListNewestFirstAsync(cursor: null, pageSize: 2);
        Assert.Equal(2, page1.Users.Count);
        Assert.NotNull(page1.NextCursor);

        var page2 = await _sut.ListNewestFirstAsync(page1.NextCursor, pageSize: 2);
        Assert.Single(page2.Users);
        Assert.Null(page2.NextCursor);
        // No overlap and no gap across the keyset boundary.
        Assert.DoesNotContain(page2.Users[0].UserId, page1.Users.Select(u => u.UserId));
    }

    [SkippableFact]
    public async Task FindByEmailAsync_DelegatesToGetByEmail()
    {
        await _sut.CreateAsync(MakeUser("u1", "find-me@example.com"));
        var result = await _sut.FindByEmailAsync("find-me@example.com");
        Assert.NotNull(result);
    }

    [SkippableFact]
    public async Task FindByIdAsync_DelegatesToGet()
    {
        await _sut.CreateAsync(MakeUser("u1", "test@example.com"));
        var result = await _sut.FindByIdAsync("u1");
        Assert.NotNull(result);
    }

    private static AuthStackUser MakeUserAt(string userId, string email, DateTimeOffset createdAt) => new()
    {
        UserId = userId,
        Email = email,
        Name = "Test User",
        CreatedAt = createdAt.ToString("O"),
        LastLoginAt = createdAt.ToString("O")
    };

    private static AuthStackUser MakeUser(string userId, string email) => new()
    {
        UserId = userId,
        Email = email,
        Name = "Test User",
        CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
        LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
    };
}
