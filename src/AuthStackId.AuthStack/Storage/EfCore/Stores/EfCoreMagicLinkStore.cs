using System.Data;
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
        // Serializable: only one concurrent caller reads and deletes the token.
        // Note: SQLite uses database-level locking rather than row-level locking for serializable
        // isolation — concurrency tests against SQLite validate logic, not true isolation.
        using var tx = await ctx.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var row = await ctx.MagicLinkTokens
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.ExpiresAt > now);
        if (row is null) return null; // let using block rollback — avoids double-dispose
        ctx.MagicLinkTokens.Remove(row);
        await ctx.SaveChangesAsync();
        await tx.CommitAsync();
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

        await using var ctx = factory.CreateDbContext();
        // Serializable, like the passkey email codes: concurrent sends cannot both take the last one.
        using var tx = await ctx.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var row = await ctx.MagicLinkSends.FirstOrDefaultAsync(s => s.Email == email);

        if (row is not null && row.WindowStartsAt > windowFloor)
        {
            if (row.Sends >= limit.MaxSends)
                return false;
            row.Sends++;
        }
        else if (row is not null)
        {
            row.Sends = 1;
            row.WindowStartsAt = now;
        }
        else
        {
            row = new MagicLinkSendRow { Email = email, Sends = 1, WindowStartsAt = now };
            ctx.MagicLinkSends.Add(row);
        }

        row.ExpiresAt = row.WindowStartsAt + (long)limit.Window.TotalSeconds;
        await ctx.SaveChangesAsync();
        await tx.CommitAsync();
        return true;
    }
}
