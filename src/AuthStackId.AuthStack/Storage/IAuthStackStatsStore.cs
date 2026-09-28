namespace AuthStackId.AuthStack.Storage;

/// <summary>One counter's value for one period bucket ("all-time", "2026", "2026-09", "2026-09-27",
/// "2026-W39") — the bucket set <c>Statistics.StatsPeriods</c> computes. Used both for
/// <see cref="IAuthStackStatsStore.IncrementAsync"/> (Amount is a delta) and
/// <see cref="IAuthStackStatsStore.SetAsync"/> (Amount is the new value).</summary>
public sealed record StatsCounterUpdate(string Period, string Counter, long Amount);

/// <summary>A period bucket's counters as last read — "SignUps", "SignIns", "SignIns:{provider}" and
/// "ActiveUsers" today; any other counter name a caller wrote is returned too.</summary>
public sealed record StatsSnapshot(string Period, IReadOnlyDictionary<string, long> Counters);

/// <summary>The admin dashboard's counters — opt-in storage that comes with <c>AddAdmin</c>. Every
/// sign-in calls <see cref="IncrementAsync"/> regardless of whether the admin area is turned on; the
/// default no-op registration (see <c>NoOpStatsStore</c>) is what makes that safe for a deployment
/// that has not provisioned a stats table.</summary>
public interface IAuthStackStatsStore
{
    /// <summary>Adds each update's Amount to the named counter in the named period bucket. Never
    /// throws to a caller expected to tolerate a failure — see <c>Statistics.SignInStatsRecorder</c>,
    /// the only intended caller from the sign-in paths.</summary>
    Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default);

    /// <summary>Overwrites the named counter in the named period bucket with Amount. Used only by the
    /// one-time sign-up history rebuild, which computes each bucket's true total from every user's
    /// CreatedAt and must replace what is there rather than add to it — a second run changes nothing.</summary>
    Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default);

    /// <summary>Marks userId as active in every one of the given period buckets — idempotent, so a
    /// second call for a user already recorded in a bucket changes nothing there. This is what backs
    /// the "ActiveUsers" counter in <see cref="GetAsync"/>: a period's ActiveUsers is the count of
    /// distinct users ever recorded into it, not an incremented total, which is what guarantees a
    /// wider bucket (a month) never reports fewer active users than a narrower bucket it contains (one
    /// of its weeks) — every sign-in records the user into every granularity its moment falls into, at
    /// once, so a wider bucket's set is always a superset of any narrower one nested inside it.</summary>
    Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default);

    /// <summary>The counters recorded for one period bucket, or all zero if nothing has been recorded
    /// for it yet. "ActiveUsers" here is derived from <see cref="RecordActiveUserAsync"/>'s
    /// membership, not a value ever written by <see cref="IncrementAsync"/> or <see cref="SetAsync"/>.</summary>
    Task<StatsSnapshot> GetAsync(string period, CancellationToken ct = default);
}
