using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreAuditStoreTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly EfCoreAuditStore _sut;

    public EfCoreAuditStoreTests()
    {
        IDbContextFactory<AuthStackDbContext> factory;
        (factory, _connection) = EfCoreTestDb.CreateFactory();
        _sut = new EfCoreAuditStore(factory);
    }

    public void Dispose() => _connection.Dispose();

    [Fact]
    public async Task GetForUserAsync_UnknownUser_ReturnsEmpty()
    {
        Assert.Empty(await _sut.GetForUserAsync("does-not-exist"));
    }

    [Fact]
    public async Task RecordAsync_ThenGetForUserAsync_RoundTrips()
    {
        await _sut.RecordAsync(new AuditEntry("u1", "admin-1", "lock", "fraud report", "2026-09-27T10:00:00Z"));

        var entries = await _sut.GetForUserAsync("u1");

        var entry = Assert.Single(entries);
        Assert.Equal("u1", entry.UserId);
        Assert.Equal("admin-1", entry.ActorId);
        Assert.Equal("lock", entry.Action);
        Assert.Equal("fraud report", entry.Detail);
    }

    [Fact]
    public async Task GetForUserAsync_ReturnsNewestFirst()
    {
        await _sut.RecordAsync(new AuditEntry("u1", "admin-1", "lock", null, "2026-09-27T10:00:00Z"));
        await _sut.RecordAsync(new AuditEntry("u1", "admin-1", "unlock", null, "2026-09-27T11:00:00Z"));

        var entries = await _sut.GetForUserAsync("u1");

        Assert.Equal(["unlock", "lock"], entries.Select(e => e.Action));
    }

    [Fact]
    public async Task GetForUserAsync_DifferentUsers_AreIndependent()
    {
        await _sut.RecordAsync(new AuditEntry("u1", "admin-1", "lock", null, "2026-09-27T10:00:00Z"));
        await _sut.RecordAsync(new AuditEntry("u2", "admin-1", "lock", null, "2026-09-27T10:00:00Z"));

        Assert.Single(await _sut.GetForUserAsync("u1"));
        Assert.Single(await _sut.GetForUserAsync("u2"));
    }

    [Fact]
    public async Task GetForUserAsync_RespectsLimit()
    {
        for (var i = 0; i < 5; i++)
            await _sut.RecordAsync(new AuditEntry("u1", "admin-1", "unlock", null, $"2026-09-27T{10 + i:D2}:00:00Z"));

        var entries = await _sut.GetForUserAsync("u1", limit: 2);

        Assert.Equal(2, entries.Count);
    }
}
