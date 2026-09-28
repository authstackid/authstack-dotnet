using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthStackId.AuthStack.Tests.Statistics;

public class SignInStatsRecorderTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 27, 14, 0, 0, TimeSpan.Zero);
    private static readonly string[] AllBuckets = ["all-time", "2026", "2026-09", "2026-09-27", "2026-W39"];

    private static async Task<long> CounterAsync(IAuthStackStatsStore stats, string period, string counter)
    {
        var snapshot = await stats.GetAsync(period);
        return snapshot.Counters.GetValueOrDefault(counter);
    }

    [Fact]
    public async Task NewUser_IncrementsSignUpsAndActiveUsersInEveryBucket()
    {
        var stats = new InMemoryStatsStore();

        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: true, NullLogger.Instance, now: Now);

        foreach (var period in AllBuckets)
        {
            Assert.Equal(1, await CounterAsync(stats, period, "SignUps"));
            Assert.Equal(1, await CounterAsync(stats, period, "ActiveUsers"));
        }
    }

    [Fact]
    public async Task ReturningUser_DoesNotIncrementSignUps()
    {
        var stats = new InMemoryStatsStore();

        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: false, NullLogger.Instance, now: Now);

        Assert.Equal(0, await CounterAsync(stats, "all-time", "SignUps"));
    }

    [Fact]
    public async Task ReturningUser_IsActiveInEveryBucketRegardlessOfPreviousLogin()
    {
        // Whatever this user's LastLoginAt was before — long ago, or stale/seeded data that never
        // went through this recorder — a real sign-in now marks them active in every bucket "now"
        // falls into. Unlike the old previous-vs-bucket-start comparison, there is no scenario where
        // a wider bucket (month/year/all-time) fails to pick this up while a narrower one (day/week)
        // does — the point of the set-membership design is that this can no longer happen.
        var stats = new InMemoryStatsStore();

        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: false, NullLogger.Instance, now: Now);

        foreach (var period in AllBuckets)
            Assert.Equal(1, await CounterAsync(stats, period, "ActiveUsers"));
    }

    [Fact]
    public async Task SameUser_TwoSignInsInTheSameBucket_CountsOnce()
    {
        var stats = new InMemoryStatsStore();

        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: false, NullLogger.Instance, now: Now);
        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: false, NullLogger.Instance, now: Now.AddHours(1));

        foreach (var period in AllBuckets)
            Assert.Equal(1, await CounterAsync(stats, period, "ActiveUsers"));
    }

    [Fact]
    public async Task DifferentUsers_SameBucket_BothCount()
    {
        var stats = new InMemoryStatsStore();

        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: false, NullLogger.Instance, now: Now);
        await SignInStatsRecorder.RecordAsync(stats, "u2", isNew: false, NullLogger.Instance, now: Now);

        foreach (var period in AllBuckets)
            Assert.Equal(2, await CounterAsync(stats, period, "ActiveUsers"));
    }

    [Fact]
    public async Task NarrowerBucket_NeverExceedsAWiderBucketThatContainsIt()
    {
        // The property the redesign exists to guarantee: a day is inside its week, month, year and
        // all-time, so none of the wider counts can ever fall below the day's.
        var stats = new InMemoryStatsStore();

        await SignInStatsRecorder.RecordAsync(stats, "u1", isNew: false, NullLogger.Instance, now: Now);
        await SignInStatsRecorder.RecordAsync(stats, "u2", isNew: true, NullLogger.Instance, now: Now.AddDays(-40));

        var day = await CounterAsync(stats, "2026-09-27", "ActiveUsers");
        var week = await CounterAsync(stats, "2026-W39", "ActiveUsers");
        var month = await CounterAsync(stats, "2026-09", "ActiveUsers");
        var year = await CounterAsync(stats, "2026", "ActiveUsers");
        var allTime = await CounterAsync(stats, "all-time", "ActiveUsers");

        Assert.True(day <= week);
        Assert.True(month <= year);
        Assert.True(year <= allTime);
        Assert.Equal(1, day);
        Assert.Equal(2, allTime);
    }

    [Fact]
    public async Task StoreThrows_DoesNotPropagate()
    {
        var stats = new ThrowingStatsStore();

        var ex = await Record.ExceptionAsync(() =>
            SignInStatsRecorder.RecordAsync(stats, "u1", isNew: true, NullLogger.Instance, now: Now));

        Assert.Null(ex);
    }

    private sealed class ThrowingStatsStore : IAuthStackStatsStore
    {
        public Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default) =>
            throw new InvalidOperationException("stats table unreachable");

        public Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default) =>
            throw new InvalidOperationException("stats table unreachable");

        public Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default) =>
            throw new InvalidOperationException("stats table unreachable");

        public Task<StatsSnapshot> GetAsync(string period, CancellationToken ct = default) =>
            throw new InvalidOperationException("stats table unreachable");
    }
}
