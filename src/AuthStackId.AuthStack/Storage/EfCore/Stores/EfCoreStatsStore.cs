using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreStatsStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackStatsStore
{
    public async Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        foreach (var update in updates)
            await IncrementOneAsync(ctx, update, ct);
    }

    public async Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        foreach (var value in values)
            await SetOneAsync(ctx, value, ct);
    }

    public async Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        foreach (var period in periods)
            await RecordOneActiveUserAsync(ctx, period, userId, ct);
    }

    public async Task<StatsSnapshot> GetAsync(string period, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        var rows = await ctx.StatsCounters.Where(c => c.Period == period).ToListAsync(ct);
        var counters = rows.ToDictionary(r => r.Counter, r => r.Value);

        // ActiveUsers is never itself a StatsCounterRow — it is COUNT(*) over the membership rows
        // RecordActiveUserAsync inserts.
        var activeUsers = await ctx.StatsActiveUsers.CountAsync(s => s.Period == period, ct);
        if (activeUsers > 0)
            counters["ActiveUsers"] = activeUsers;

        return new StatsSnapshot(period, counters);
    }

    /// <summary>A single atomic <c>UPDATE ... SET Value = Value + @amount</c> when the (period,
    /// counter) row already exists. The first write for a bucket's counter has no row to update —
    /// insert it, and if a concurrent sign-in's insert won the unique constraint first, fall back to
    /// the update, which by then finds the row it just lost the race to create.</summary>
    private static async Task IncrementOneAsync(AuthStackDbContext ctx, StatsCounterUpdate update, CancellationToken ct)
    {
        var rows = await ctx.StatsCounters
            .Where(c => c.Period == update.Period && c.Counter == update.Counter)
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.Value, x => x.Value + update.Amount), ct);
        if (rows > 0)
            return;

        ctx.StatsCounters.Add(new StatsCounterRow { Period = update.Period, Counter = update.Counter, Value = update.Amount });
        try
        {
            await ctx.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            ctx.ChangeTracker.Clear();
            await ctx.StatsCounters
                .Where(c => c.Period == update.Period && c.Counter == update.Counter)
                .ExecuteUpdateAsync(c => c.SetProperty(x => x.Value, x => x.Value + update.Amount), ct);
        }
    }

    /// <summary>Same insert-then-fall-back-to-update shape as <see cref="IncrementOneAsync"/>, but
    /// overwriting rather than adding — used only by the sign-up history rebuild.</summary>
    private static async Task SetOneAsync(AuthStackDbContext ctx, StatsCounterUpdate value, CancellationToken ct)
    {
        var rows = await ctx.StatsCounters
            .Where(c => c.Period == value.Period && c.Counter == value.Counter)
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.Value, value.Amount), ct);
        if (rows > 0)
            return;

        ctx.StatsCounters.Add(new StatsCounterRow { Period = value.Period, Counter = value.Counter, Value = value.Amount });
        try
        {
            await ctx.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            ctx.ChangeTracker.Clear();
            await ctx.StatsCounters
                .Where(c => c.Period == value.Period && c.Counter == value.Counter)
                .ExecuteUpdateAsync(c => c.SetProperty(x => x.Value, value.Amount), ct);
        }
    }

    /// <summary>Insert-if-absent: membership is binary, so there is no value to update on a repeat
    /// call — only whether the row already exists. Losing the insert race to a concurrent sign-in
    /// recording the same (Period, UserId) lands in the same already-recorded state this call wanted,
    /// so that failure is swallowed rather than retried.</summary>
    private static async Task RecordOneActiveUserAsync(AuthStackDbContext ctx, string period, string userId, CancellationToken ct)
    {
        var exists = await ctx.StatsActiveUsers.AnyAsync(s => s.Period == period && s.UserId == userId, ct);
        if (exists)
            return;

        ctx.StatsActiveUsers.Add(new StatsActiveUserRow { Period = period, UserId = userId });
        try
        {
            await ctx.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            ctx.ChangeTracker.Clear();
        }
    }
}
