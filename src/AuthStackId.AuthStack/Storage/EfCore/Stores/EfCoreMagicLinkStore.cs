using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreMagicLinkStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackMagicLinkStore
{
    public async Task StoreAsync(MagicLinkToken token)
    {
        var expiresAt = DateTimeOffset.Parse(token.ExpiresAt).ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        ctx.MagicLinkTokens.Add(new MagicLinkTokenRow
        {
            TokenHash = token.TokenHash,
            Email = token.Email,
            ExpiresAt = expiresAt
        });
        await ctx.SaveChangesAsync();
    }

    public async Task<MagicLinkToken?> ConsumeAsync(string tokenHash)
    {
        await using var ctx = factory.CreateDbContext();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var row = await ctx.MagicLinkTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.ExpiresAt > now);
        if (row is null) return null;

        // One DELETE statement, and only the caller whose statement removed the row owns the token.
        // A read-then-delete in a serializable transaction made the loser of two concurrent calls fail
        // with a serialization error on PostgreSQL and SQL Server, which reached the person as a 500.
        var deleted = await ctx.MagicLinkTokens
            .Where(t => t.TokenHash == tokenHash && t.ExpiresAt > now)
            .ExecuteDeleteAsync();
        if (deleted != 1) return null;

        return new MagicLinkToken
        {
            TokenHash = row.TokenHash,
            Email = row.Email,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(row.ExpiresAt).ToString("O"),
            Ttl = row.ExpiresAt
        };
    }

    public async Task<bool> TryCountSendAsync(string email, SendLimitOptions limit)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var windowFloor = DateTimeOffset.UtcNow.Subtract(limit.Window).ToUnixTimeSeconds();
        var windowSeconds = (long)limit.Window.TotalSeconds;

        await using var ctx = factory.CreateDbContext();

        // Each step is one statement that decides and writes at once, so concurrent sends cannot both
        // take the last one, and none needs a serializable transaction, whose loser fails with a
        // serialization error on PostgreSQL and SQL Server. A loop, since the row can be created, or its
        // window can end, between two steps.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            // In the window with a send to spare: count one.
            var counted = await ctx.MagicLinkSends
                .Where(s => s.Email == email && s.WindowStartsAt > windowFloor && s.Sends < limit.MaxSends)
                .ExecuteUpdateAsync(set => set.SetProperty(s => s.Sends, s => s.Sends + 1));
            if (counted == 1) return true;

            // The window is over: start another with this send.
            var restarted = await ctx.MagicLinkSends
                .Where(s => s.Email == email && s.WindowStartsAt <= windowFloor)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(s => s.Sends, 1)
                    .SetProperty(s => s.WindowStartsAt, now)
                    .SetProperty(s => s.ExpiresAt, now + windowSeconds));
            if (restarted == 1) return true;

            var row = await ctx.MagicLinkSends.AsNoTracking().FirstOrDefaultAsync(s => s.Email == email);
            if (row is not null)
            {
                // In the window at the limit: refused, and nothing is counted. Otherwise the row changed
                // since the two statements, and they run again.
                if (row.WindowStartsAt > windowFloor && row.Sends >= limit.MaxSends)
                    return false;
                continue;
            }

            ctx.MagicLinkSends.Add(new MagicLinkSendRow
            {
                Email = email, Sends = 1, WindowStartsAt = now, ExpiresAt = now + windowSeconds,
            });
            try
            {
                await ctx.SaveChangesAsync();
                return true;
            }
            catch (DbUpdateException ex) when (EfCoreUserStore.IsUniqueConstraintViolation(ex))
            {
                // Another send created the row first: count against it.
                ctx.ChangeTracker.Clear();
            }
        }

        throw new InvalidOperationException($"Could not count a magic-link send for '{email}': its row kept changing.");
    }
}
