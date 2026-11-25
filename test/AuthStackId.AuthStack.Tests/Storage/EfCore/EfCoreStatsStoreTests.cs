using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCoreStatsStoreTests : IDisposable
{
    public sealed class Sqlite() : EfCoreStatsStoreTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreStatsStoreTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreStatsStoreTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;
    private readonly EfCoreStatsStore _sut;

    private EfCoreStatsStoreTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        _sut = new EfCoreStatsStore(_db.Factory);
    }

    public void Dispose() => _db.Dispose();

    [SkippableFact]
    public async Task GetAsync_UnknownPeriod_ReturnsEmptyCounters()
    {
        var snapshot = await _sut.GetAsync("2026-09-27");
        Assert.Empty(snapshot.Counters);
    }

    [SkippableFact]
    public async Task IncrementAsync_FirstWrite_InsertsRow()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 1)]);
        Assert.Equal(1, (await _sut.GetAsync("2026-09-27")).Counters["SignIns"]);
    }

    [SkippableFact]
    public async Task IncrementAsync_SecondWrite_AddsToExistingValue()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 1)]);
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 4)]);

        Assert.Equal(5, (await _sut.GetAsync("2026-09-27")).Counters["SignIns"]);
    }

    [SkippableFact]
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

    [SkippableFact]
    public async Task SetAsync_OverwritesRatherThanAdds()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("all-time", "SignUps", 7)]);
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 4)]);

        Assert.Equal(4, (await _sut.GetAsync("all-time")).Counters["SignUps"]);
    }

    [SkippableFact]
    public async Task SetAsync_FirstWrite_InsertsRow()
    {
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 9)]);
        Assert.Equal(9, (await _sut.GetAsync("all-time")).Counters["SignUps"]);
    }

    [SkippableFact]
    public async Task RecordActiveUserAsync_DifferentUsers_BothCount()
    {
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u1");
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u2");

        Assert.Equal(2, (await _sut.GetAsync("2026-09-27")).Counters["ActiveUsers"]);
    }

    [SkippableFact]
    public async Task RecordActiveUserAsync_SameUserTwice_CountsOnce()
    {
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u1");
        await _sut.RecordActiveUserAsync(["2026-09-27"], "u1");

        Assert.Equal(1, (await _sut.GetAsync("2026-09-27")).Counters["ActiveUsers"]);
    }

    [SkippableFact]
    public async Task RecordActiveUserAsync_RecordsIntoEveryGivenPeriod()
    {
        await _sut.RecordActiveUserAsync(["all-time", "2026", "2026-09"], "u1");

        Assert.Equal(1, (await _sut.GetAsync("all-time")).Counters["ActiveUsers"]);
        Assert.Equal(1, (await _sut.GetAsync("2026")).Counters["ActiveUsers"]);
        Assert.Equal(1, (await _sut.GetAsync("2026-09")).Counters["ActiveUsers"]);
    }
}
