using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Statistics;

/// <summary>Turns one sign-in into the counter updates <see cref="IAuthStackStatsStore"/> records —
/// the only place that logic lives, so every sign-in path (OAuth callback, register, magic-link)
/// calls this instead of building the bucket list itself.</summary>
internal static class SignInStatsRecorder
{
    /// <param name="now">The sign-in's moment. Defaults to <see cref="DateTimeOffset.UtcNow"/>;
    /// overridable so tests can place a sign-in on either side of a bucket boundary.</param>
    internal static async Task RecordAsync(
        IAuthStackStatsStore stats,
        string userId,
        bool isNew,
        ILogger logger,
        CancellationToken ct = default,
        DateTimeOffset? now = null)
    {
        var periods = StatsPeriods.BucketsFor(now ?? DateTimeOffset.UtcNow).Select(b => b.Key).ToList();

        try
        {
            if (isNew)
                await stats.IncrementAsync(periods.Select(p => new StatsCounterUpdate(p, "SignUps", 1)).ToList(), ct);

            // Unconditional, every sign-in: RecordActiveUserAsync is itself idempotent per (period,
            // userId), so a returning user signing in twice within the same bucket only records once
            // there. Recording into every granularity at once — day, week, month, year, all-time — is
            // what keeps a wider bucket's count always at least as large as a narrower one it
            // contains, since its membership set is a superset built the same way.
            await stats.RecordActiveUserAsync(periods, userId, ct);
        }
        catch (Exception ex)
        {
            // The sign-in already succeeded and its response is already decided — a counter store
            // that is unreachable, or a stats table that was never provisioned, is a dashboard
            // problem, not a sign-in problem.
            logger.LogWarning(ex, "Stats counter update failed");
        }
    }
}
