using AuthStackId.AuthStack.Statistics;

namespace AuthStackId.AuthStack.Tests.Statistics;

public class StatsPeriodsTests
{
    [Fact]
    public void BucketsFor_ReturnsAllFiveBucketKeys()
    {
        var moment = new DateTimeOffset(2026, 9, 27, 14, 30, 0, TimeSpan.Zero);
        var buckets = StatsPeriods.BucketsFor(moment);

        Assert.Equal(
            ["all-time", "2026", "2026-09", "2026-09-27", "2026-W39"],
            buckets.Select(b => b.Key));
    }

    [Fact]
    public void BucketsFor_AllTime_StartsAtMinValue()
    {
        var buckets = StatsPeriods.BucketsFor(DateTimeOffset.UtcNow);
        Assert.Equal(DateTimeOffset.MinValue, buckets.Single(b => b.Key == "all-time").Start);
    }

    [Fact]
    public void BucketsFor_DayBucket_StartsAtMidnightUtc()
    {
        var moment = new DateTimeOffset(2026, 9, 27, 14, 30, 0, TimeSpan.Zero);
        var buckets = StatsPeriods.BucketsFor(moment);
        Assert.Equal(new DateTimeOffset(2026, 9, 27, 0, 0, 0, TimeSpan.Zero), buckets.Single(b => b.Key == "2026-09-27").Start);
    }

    [Fact]
    public void BucketsFor_MonthBucket_StartsOnTheFirst()
    {
        var moment = new DateTimeOffset(2026, 9, 27, 14, 30, 0, TimeSpan.Zero);
        var buckets = StatsPeriods.BucketsFor(moment);
        Assert.Equal(new DateTimeOffset(2026, 9, 1, 0, 0, 0, TimeSpan.Zero), buckets.Single(b => b.Key == "2026-09").Start);
    }

    [Fact]
    public void BucketsFor_YearBucket_StartsOnJan1st()
    {
        var moment = new DateTimeOffset(2026, 9, 27, 14, 30, 0, TimeSpan.Zero);
        var buckets = StatsPeriods.BucketsFor(moment);
        Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), buckets.Single(b => b.Key == "2026").Start);
    }

    [Fact]
    public void BucketsFor_WeekBucket_StartsOnMonday()
    {
        // 2026-09-27 is a Sunday; its ISO week (W39) runs Monday 2026-09-21 to Sunday 2026-09-27.
        var moment = new DateTimeOffset(2026, 9, 27, 14, 30, 0, TimeSpan.Zero);
        var buckets = StatsPeriods.BucketsFor(moment);
        Assert.Equal(new DateTimeOffset(2026, 9, 21, 0, 0, 0, TimeSpan.Zero), buckets.Single(b => b.Key == "2026-W39").Start);
    }

    [Fact]
    public void BucketsFor_LateDecember_WeekKeyCanFallInNextIsoYear()
    {
        // 2026-12-31 is a Thursday in ISO week 53 of ISO year 2026 — the neighbouring-ISO-year case
        // the XML doc on StatsPeriods calls out.
        var moment = new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);
        var buckets = StatsPeriods.BucketsFor(moment);
        Assert.Equal("2026-W53", buckets.Single(b => b.Start.Year == 2026 && b.Start.Month == 12 && b.Start.Day == 28).Key);
    }

    [Fact]
    public void MembershipExpiryFor_Day_IsADayAfterTheBucketEnds()
    {
        Assert.Equal(
            new DateTimeOffset(2026, 9, 29, 0, 0, 0, TimeSpan.Zero),
            StatsPeriods.MembershipExpiryFor("2026-09-27"));
    }

    [Fact]
    public void MembershipExpiryFor_Week_IsADayAfterTheWeekEnds()
    {
        // W39 of 2026 runs Monday 2026-09-21 to Sunday 2026-09-27.
        Assert.Equal(
            new DateTimeOffset(2026, 9, 29, 0, 0, 0, TimeSpan.Zero),
            StatsPeriods.MembershipExpiryFor("2026-W39"));
    }

    [Fact]
    public void MembershipExpiryFor_WeekThatSpansTheNewYear_EndsInTheNextYear()
    {
        // 2026-W53 runs Monday 2026-12-28 to Sunday 2027-01-03.
        Assert.Equal(
            new DateTimeOffset(2027, 1, 5, 0, 0, 0, TimeSpan.Zero),
            StatsPeriods.MembershipExpiryFor("2026-W53"));
    }

    [Theory]
    [InlineData("all-time")]
    [InlineData("2026")]
    [InlineData("2026-09")]
    public void MembershipExpiryFor_MonthYearAndAllTime_IsNull(string periodKey)
    {
        Assert.Null(StatsPeriods.MembershipExpiryFor(periodKey));
    }

    [Theory]
    [InlineData("2026-W00")]
    [InlineData("2026-W54")]
    [InlineData("2025-W53")]
    [InlineData("0000-W01")]
    [InlineData("2026-Wxx")]
    [InlineData("2026-09-99")]
    public void MembershipExpiryFor_KeyThatIsNotARealDayOrWeek_IsNull(string periodKey)
    {
        Assert.Null(StatsPeriods.MembershipExpiryFor(periodKey));
    }

    [Fact]
    public void MembershipExpiryFor_EveryBucketKeyBucketsForProduces_ExpiresOnlyDayAndWeek()
    {
        var moment = new DateTimeOffset(2026, 9, 27, 14, 30, 0, TimeSpan.Zero);

        var expiring = StatsPeriods.BucketsFor(moment)
            .Where(b => StatsPeriods.MembershipExpiryFor(b.Key) is not null)
            .Select(b => b.Key);

        Assert.Equal(["2026-09-27", "2026-W39"], expiring);
    }
}
