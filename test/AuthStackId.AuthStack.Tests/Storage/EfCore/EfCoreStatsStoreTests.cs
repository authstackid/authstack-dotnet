using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreStatsStoreTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly EfCoreStatsStore _sut;

    public EfCoreStatsStoreTests()
    {
        IDbContextFactory<AuthStackDbContext> factory;
        (factory, _connection) = EfCoreTestDb.CreateFactory();
        _sut = new EfCoreStatsStore(factory);
    }

    public void Dispose() => _connection.Dispose();

    [Fact]
    public async Task GetAsync_UnknownPeriod_ReturnsEmptyCounters()
    {
        var snapshot = await _sut.GetAsync("2026-09-27");
        Assert.Empty(snapshot.Counters);
    }

    [Fact]
    public async Task IncrementAsync_FirstWrite_InsertsRow()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 1)]);
        Assert.Equal(1, (await _sut.GetAsync("2026-09-27")).Counters["SignIns"]);
    }

    [Fact]
    public async Task IncrementAsync_SecondWrite_AddsToExistingValue()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 1)]);
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 4)]);

        Assert.Equal(5, (await _sut.GetAsync("2026-09-27")).Counters["SignIns"]);
    }

    [Fact]
    public async Task IncrementAsync_MultipleCountersSamePeriod_AreIndependent()
    {
        await _sut.IncrementAsync(
        [
            new StatsCounterUpdate("2026-09-27", "SignIns", 3),
            new StatsCounterUpdate("2026-09-27", "SignIns:google", 2),
        ]);

        var snapshot = await _sut.GetAsync("2026-09-27");
        Assert.Equal(3, snapshot.Counters["SignIns"]);
        Assert.Equal(2, snapshot.Counters["SignIns:google"]);
    }

    [Fact]
    public async Task SetAsync_OverwritesRatherThanAdds()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("all-time", "SignUps", 7)]);
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 4)]);

        Assert.Equal(4, (await _sut.GetAsync("all-time")).Counters["SignUps"]);
    }

    [Fact]
    public async Task SetAsync_FirstWrite_InsertsRow()
    {
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 9)]);
        Assert.Equal(9, (await _sut.GetAsync("all-time")).Counters["SignUps"]);
    }

    [Fact]
    public async Task RecordActiveUserAsync_DifferentUsers_BothCount()
    {
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u1");
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u2");

        Assert.Equal(2, (await _sut.GetAsync("2026-09-27")).Counters["ActiveUsers"]);
    }

    [Fact]
    public async Task RecordActiveUserAsync_SameUserTwice_CountsOnce()
    {
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u1");
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u1");

        Assert.Equal(1, (await _sut.GetAsync("2026-09-27")).Counters["ActiveUsers"]);
    }

    [Fact]
    public async Task RecordActiveUserAsync_RecordsIntoEveryGivenPeriod()
    {
        await _sut.RecordActiveUserAsync(["all-time", "2026", "2026-09"], "u1");

        Assert.Equal(1, (await _sut.GetAsync("all-time")).Counters["ActiveUsers"]);
        Assert.Equal(1, (await _sut.GetAsync("2026")).Counters["ActiveUsers"]);
        Assert.Equal(1, (await _sut.GetAsync("2026-09")).Counters["ActiveUsers"]);
    }
}
