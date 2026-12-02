using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

/// <summary>Tables <c>saml_attempts</c>, one row per (Provider, Slot), and <c>saml_attempt_counters</c>,
/// one row per provider.</summary>
internal class EfCoreSamlAttemptStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackSamlAttemptStore
{
    // A counter row is made once per provider; losing that insert to another request is retried
    // as an update, which then finds the row. More than a few rounds means something else is wrong.
    private const int CounterRounds = 5;

    /// <summary>An update and a read of the counter in one transaction: the update holds the row until the
    /// commit, so the read sees this request's value and no other's, on every database.</summary>
    public async Task<int> NextSlotAsync(string provider, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        for (var round = 0; round < CounterRounds; round++)
        {
            await using var transaction = await ctx.Database.BeginTransactionAsync(ct);
            var updated = await ctx.SamlAttemptCounters
                .Where(c => c.Provider == provider)
                .ExecuteUpdateAsync(c => c.SetProperty(x => x.Counter, x => x.Counter + 1), ct);
            if (updated > 0)
            {
                var counter = await ctx.SamlAttemptCounters
                    .Where(c => c.Provider == provider)
                    .Select(c => c.Counter)
                    .SingleAsync(ct);
                await transaction.CommitAsync(ct);
                return SamlAttemptRing.SlotOf(counter - 1);
            }

            ctx.SamlAttemptCounters.Add(new SamlAttemptCounterRow { Provider = provider, Counter = 1 });
            try
            {
                await ctx.SaveChangesAsync(ct);
                await transaction.CommitAsync(ct);
                return 0;
            }
            catch (DbUpdateException ex) when (UniqueConstraint.IsViolation(ex))
            {
                await transaction.RollbackAsync(ct);
                ctx.ChangeTracker.Clear();
            }
        }
        throw new InvalidOperationException(
            $"The SAML attempt counter of provider '{provider}' could not be moved on in {CounterRounds} rounds.");
    }

    public async Task WriteAsync(int slot, SamlAttempt attempt, CancellationToken ct = default)
    {
        var json = SamlAttemptJson.Write(attempt);
        var answered = attempt.Answer is not null;
        await using var ctx = factory.CreateDbContext();
        if (await OverwriteAsync(ctx, slot, attempt, answered, json, ct) > 0)
            return;

        ctx.SamlAttempts.Add(new SamlAttemptRow
        {
            Provider = attempt.Provider,
            Slot = slot,
            AttemptId = attempt.Id,
            Answered = answered,
            Data = json,
        });
        try
        {
            await ctx.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (UniqueConstraint.IsViolation(ex))
        {
            // Another attempt made the slot's row first: this one is newer, so it overwrites it.
            ctx.ChangeTracker.Clear();
            await OverwriteAsync(ctx, slot, attempt, answered, json, ct);
        }
    }

    public async Task<bool> AnswerAsync(
        string provider, int slot, string attemptId, SamlAnswer answer, CancellationToken ct = default)
    {
        if (await GetAsync(provider, slot, ct) is not { Answer: null } attempt || attempt.Id != attemptId)
            return false;

        var json = SamlAttemptJson.Write(attempt with { Answer = answer });
        await using var ctx = factory.CreateDbContext();
        // The slot may have been taken by a newer attempt, or answered, since it was read.
        var updated = await ctx.SamlAttempts
            .Where(a => a.Provider == provider && a.Slot == slot && a.AttemptId == attemptId && !a.Answered)
            .ExecuteUpdateAsync(a => a
                .SetProperty(x => x.Answered, true)
                .SetProperty(x => x.Data, json), ct);
        return updated > 0;
    }

    public async Task<SamlAttempt?> GetAsync(string provider, int slot, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        var data = await ctx.SamlAttempts
            .Where(a => a.Provider == provider && a.Slot == slot)
            .Select(a => a.Data)
            .SingleOrDefaultAsync(ct);
        return SamlAttemptJson.Read(data);
    }

    public async Task<IReadOnlyList<SamlAttempt>> ListAsync(string provider, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        var rows = await ctx.SamlAttempts
            .Where(a => a.Provider == provider)
            .Select(a => a.Data)
            .ToListAsync(ct);
        return rows.Select(SamlAttemptJson.Read).OfType<SamlAttempt>().ToList();
    }

    public async Task DeleteAsync(string provider, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.SamlAttempts.Where(a => a.Provider == provider).ExecuteDeleteAsync(ct);
        await ctx.SamlAttemptCounters.Where(c => c.Provider == provider).ExecuteDeleteAsync(ct);
    }

    private static Task<int> OverwriteAsync(
        AuthStackDbContext ctx, int slot, SamlAttempt attempt, bool answered, string json, CancellationToken ct) =>
        ctx.SamlAttempts
            .Where(a => a.Provider == attempt.Provider && a.Slot == slot)
            .ExecuteUpdateAsync(a => a
                .SetProperty(x => x.AttemptId, attempt.Id)
                .SetProperty(x => x.Answered, answered)
                .SetProperty(x => x.Data, json), ct);
}
