using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemoryStatsStoreTests
{
    private readonly InMemoryStatsStore _sut = new();

    [Fact]
    public async Task GetAsync_UnknownPeriod_ReturnsEmptyCounters()
    {
        var snapshot = await _sut.GetAsync("2026-09-27");
        Assert.Empty(snapshot.Counters);
    }

    [Fact]
    public async Task IncrementAsync_AddsToExistingValue()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 3)]);
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 2)]);

        var snapshot = await _sut.GetAsync("2026-09-27");
        Assert.Equal(5, snapshot.Counters["SignIns"]);
    }

    [Fact]
    public async Task IncrementAsync_DifferentPeriods_AreIndependent()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("2026-09-27", "SignIns", 1)]);
        await _sut.IncrementAsync([new StatsCounterUpdate("all-time", "SignIns", 1)]);

        Assert.Equal(1, (await _sut.GetAsync("2026-09-27")).Counters["SignIns"]);
        Assert.Equal(1, (await _sut.GetAsync("all-time")).Counters["SignIns"]);
    }

    [Fact]
    public async Task SetAsync_OverwritesRatherThanAdds()
    {
        await _sut.IncrementAsync([new StatsCounterUpdate("all-time", "SignUps", 7)]);
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 4)]);

        Assert.Equal(4, (await _sut.GetAsync("all-time")).Counters["SignUps"]);
    }

    [Fact]
    public async Task SetAsync_TwiceWithSameValue_IsIdempotent()
    {
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 10)]);
        await _sut.SetAsync([new StatsCounterUpdate("all-time", "SignUps", 10)]);

        Assert.Equal(10, (await _sut.GetAsync("all-time")).Counters["SignUps"]);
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
