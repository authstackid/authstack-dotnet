using System.Globalization;
using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using static AuthStackId.AuthStack.Endpoints.AdminEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The admin API's dashboard figures and the one-time setup job that rebuilds them.
/// Mapped by <see cref="AdminEndpoints.AddAdminRoutes"/>.</summary>
internal static class AdminStatsEndpoints
{
    /// <summary>The dashboard's cards: the current period's flow (new sign-ups, sign-ins by method,
    /// active users) beside the all-time stock (total users). No compare bucket — every figure here
    /// is either a stock or the interval's own arrivals, so there is nothing to diff against.</summary>
    internal static async Task<IResult> GetStats(
        string? period, IAuthStackStatsStore stats, IAuthStackUserQuery userQuery, IServiceProvider services)
    {
        var currentPeriod = string.IsNullOrWhiteSpace(period)
            ? DateTimeOffset.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            : period;
        var current = await stats.GetAsync(currentPeriod);
        var allTime = currentPeriod == "all-time" ? current : await stats.GetAsync("all-time");

        // No sign-up history recorded yet is either a brand-new deployment (nothing to rebuild) or
        // one turning the admin area on for the first time against existing users (needs the
        // one-time backfill) — the two are told apart by whether any user actually exists.
        var needsSetup = false;
        if (GetCounter(allTime, "SignUps") == 0)
        {
            var anyUsers = await userQuery.ListNewestFirstAsync(null, pageSize: 1);
            needsSetup = anyUsers.Users.Count > 0;

            // The check above still misses its own worst case: on a backend whose "newest first"
            // listing depends on an index some rows lack (DynamoDB's created-index — see
            // IAuthStackUserReindex), it is exactly the rows needing reindexing that
            // ListNewestFirstAsync cannot see. If every user is affected, that query returns empty
            // and the check above wrongly concludes there is nothing to set up. Ask the backend
            // directly, off the base table rather than the index — only reached here, inside the
            // same SignUps-is-zero gate, so a healthy stage with real sign-up history never pays for
            // this scan.
            if (!needsSetup)
            {
                var reindex = services.GetService<IAuthStackUserReindex>();
                if (reindex is not null)
                    needsSetup = await reindex.HasUnindexedUsersAsync();
            }
        }

        return Results.Json(new
        {
            period = currentPeriod,
            current = ToStatsSummary(current),
            allTime = ToStatsSummary(allTime),
            // A live gauge (currently locked), not a period figure — one number, not split
            // across current/allTime like the flow counters above.
            lockedUsers = GetCounter(allTime, "Locked"),
            needsSetup,
        }, AdminJson);
    }

    private static object ToStatsSummary(StatsSnapshot snapshot) => new
    {
        signUps = GetCounter(snapshot, "SignUps"),
        activeUsers = GetCounter(snapshot, "ActiveUsers"),
    };

    private static long GetCounter(StatsSnapshot snapshot, string name) =>
        snapshot.Counters.TryGetValue(name, out var value) ? value : 0;

    /// <summary>The one-time setup job: reindexes any DynamoDB user rows saved before the created-
    /// index GSI existed (a no-op on backends without that gap), then rebuilds every period's
    /// SignUps count from each user's CreatedAt, the current Locked count from each user's LockedAt
    /// (both a SET, not an ADD, so running it again changes nothing). ActiveUsers is not rebuilt: only
    /// a user's latest sign-in is ever stored, so no scan can recover a period they were active in
    /// before it, and a store that expires its day and week membership rows could not take a re-run
    /// without counting those users again.</summary>
    internal static async Task<IResult> RunBackfill(
        IAuthStackUserQuery userQuery, IAuthStackStatsStore stats, IServiceProvider services)
    {
        var reindex = services.GetService<IAuthStackUserReindex>();
        var reindexed = reindex is null ? 0 : await reindex.ReindexMissingAsync();

        var signUpsByPeriod = new Dictionary<string, long>();
        var lockedCount = 0L;
        var scanned = 0;
        string? cursor = null;
        do
        {
            var page = await userQuery.ListNewestFirstAsync(cursor, pageSize: 200);
            foreach (var user in page.Users)
            {
                if (user.LockedAt is not null)
                    lockedCount++;

                if (!DateTimeOffset.TryParse(user.CreatedAt, out var createdAt))
                    continue;
                foreach (var bucket in StatsPeriods.BucketsFor(createdAt))
                    signUpsByPeriod[bucket.Key] = signUpsByPeriod.GetValueOrDefault(bucket.Key) + 1;
                scanned++;
            }
            cursor = page.NextCursor;
        } while (cursor is not null);

        var updates = signUpsByPeriod
            .Select(kv => new StatsCounterUpdate(kv.Key, "SignUps", kv.Value))
            .Append(new StatsCounterUpdate("all-time", "Locked", lockedCount))
            .ToList();
        await stats.SetAsync(updates);

        return Results.Json(new { reindexed, usersScanned = scanned }, AdminJson);
    }
}
