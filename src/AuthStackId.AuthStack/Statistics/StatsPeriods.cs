using System.Globalization;

namespace AuthStackId.AuthStack.Statistics;

/// <summary>One period bucket a moment falls into, and the instant that bucket started — the start is
/// what <see cref="SignInStatsRecorder"/> compares a user's previous LastLoginAt against to decide
/// whether this sign-in is their first activity in that bucket.</summary>
internal readonly record struct StatsPeriod(string Key, DateTimeOffset Start);

/// <summary>Computes the fixed set of period buckets a single moment counts into: an all-time running
/// total plus one bucket per granularity the dashboard's range selector can ask for. Mirrors the
/// portal's <c>AdminStatsService.PeriodKeysFor</c> key format exactly, so a bucket key produced here
/// and one produced by <c>dashboard-periods.ts</c>'s <c>resolveRange</c> for "now" always agree. All
/// computed in UTC — the frontend resolves ranges in UTC for the same reason.</summary>
internal static class StatsPeriods
{
    /// <summary>How long a day or week bucket's membership rows outlive the bucket. A sign-in is recorded
    /// within moments of its own time, so this only covers a request still in flight, or a clock a
    /// little behind, at the boundary.</summary>
    private static readonly TimeSpan MembershipGrace = TimeSpan.FromDays(1);

    /// <summary>The instant a bucket's per-user membership rows may expire, or null for a bucket whose rows
    /// stay: only day and week buckets expire theirs (cheap to drop, and the bulk of the rows), while
    /// month, year and all-time keep them. The bucket's own counters never expire. Works from the
    /// bucket key, which is all a stats store is given, in the format <see cref="BucketsFor"/> produces.</summary>
    internal static DateTimeOffset? MembershipExpiryFor(string periodKey)
    {
        if (DateTime.TryParseExact(periodKey, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var day))
            return new DateTimeOffset(day, TimeSpan.Zero).AddDays(1) + MembershipGrace;

        // "2026-W39": the year, a "W", and the two-digit ISO week.
        if (periodKey.Length == 8 && periodKey[4] == '-' && periodKey[5] == 'W'
            && int.TryParse(periodKey.AsSpan(0, 4), NumberStyles.None, CultureInfo.InvariantCulture, out var isoYear)
            && int.TryParse(periodKey.AsSpan(6, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var isoWeek)
            && isoYear is >= 1 and <= 9999
            && isoWeek >= 1 && isoWeek <= ISOWeek.GetWeeksInYear(isoYear))
        {
            var weekStart = DateTime.SpecifyKind(ISOWeek.ToDateTime(isoYear, isoWeek, DayOfWeek.Monday), DateTimeKind.Utc);
            return new DateTimeOffset(weekStart, TimeSpan.Zero).AddDays(7) + MembershipGrace;
        }

        return null;
    }

    internal static IReadOnlyList<StatsPeriod> BucketsFor(DateTimeOffset moment)
    {
        var utc = moment.UtcDateTime;
        var dayStart = new DateTimeOffset(utc.Date, TimeSpan.Zero);
        var monthStart = new DateTimeOffset(new DateTime(utc.Year, utc.Month, 1, 0, 0, 0, DateTimeKind.Utc), TimeSpan.Zero);
        var yearStart = new DateTimeOffset(new DateTime(utc.Year, 1, 1, 0, 0, 0, DateTimeKind.Utc), TimeSpan.Zero);

        var isoYear = ISOWeek.GetYear(utc);
        var isoWeek = ISOWeek.GetWeekOfYear(utc);
        var weekStart = new DateTimeOffset(DateTime.SpecifyKind(ISOWeek.ToDateTime(isoYear, isoWeek, DayOfWeek.Monday), DateTimeKind.Utc), TimeSpan.Zero);

        return
        [
            // No start a real sign-in could ever predate, so a returning user only adds to this
            // bucket once — on the sign-in that first populates their LastLoginAt.
            new StatsPeriod("all-time", DateTimeOffset.MinValue),
            new StatsPeriod(utc.ToString("yyyy", CultureInfo.InvariantCulture), yearStart),
            new StatsPeriod(utc.ToString("yyyy-MM", CultureInfo.InvariantCulture), monthStart),
            new StatsPeriod(utc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), dayStart),
            new StatsPeriod($"{isoYear:D4}-W{isoWeek:D2}", weekStart),
        ];
    }
}
