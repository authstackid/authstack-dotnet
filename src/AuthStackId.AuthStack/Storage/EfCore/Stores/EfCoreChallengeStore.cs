using System.Data;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreChallengeStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackChallengeStore
{
    public async Task CreateAsync(PasskeyChallenge challenge)
    {
        await using var ctx = factory.CreateDbContext();
        ctx.PasskeyChallenges.Add(new PasskeyChallengeRow
        {
            ChallengeId = challenge.ChallengeId,
            Challenge = challenge.Challenge,
            UserId = challenge.UserId,
            Email = challenge.Email,
            ExpiresAt = challenge.Ttl,
        });
        await ctx.SaveChangesAsync();
    }

    public async Task<PasskeyChallenge?> ConsumeAsync(string challengeId)
    {
        await using var ctx = factory.CreateDbContext();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var row = await ctx.PasskeyChallenges
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.ChallengeId == challengeId && c.ExpiresAt >= now);
        if (row is null) return null;

        // One DELETE statement, and only the caller whose statement removed the row owns the challenge
        // — the same shape as EfCoreMagicLinkStore.ConsumeAsync.
        var deleted = await ctx.PasskeyChallenges
            .Where(c => c.ChallengeId == challengeId && c.ExpiresAt >= now)
            .ExecuteDeleteAsync();
        if (deleted != 1) return null;

        return new PasskeyChallenge
        {
            ChallengeId = row.ChallengeId,
            Challenge = row.Challenge,
            UserId = row.UserId,
            Email = row.Email,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(row.ExpiresAt).ToString("O"),
            Ttl = row.ExpiresAt,
        };
    }

    public async Task<bool> PutEmailCodeAsync(string email, string codeHash, DateTimeOffset expiresAt, SendLimitOptions limit)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var windowFloor = DateTimeOffset.UtcNow.Subtract(limit.Window).ToUnixTimeSeconds();

        await using var ctx = factory.CreateDbContext();
        using var tx = await ctx.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var row = await ctx.PasskeyEmailCodes.FirstOrDefaultAsync(c => c.Email == email);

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
            row = new PasskeyEmailCodeRow { Email = email, Sends = 1, WindowStartsAt = now };
            ctx.PasskeyEmailCodes.Add(row);
        }

        row.CodeHash = codeHash;
        row.Attempts = 0;
        row.ExpiresAt = expiresAt.ToUnixTimeSeconds();
        await ctx.SaveChangesAsync();
        await tx.CommitAsync();
        return true;
    }

    public async Task<bool> ConsumeEmailCodeAsync(string email, string codeHash)
    {
        await using var ctx = factory.CreateDbContext();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        // A matching code is spent by one DELETE statement that only one caller can win.
        var spent = await ctx.PasskeyEmailCodes
            .Where(c => c.Email == email && c.CodeHash == codeHash
                && c.Attempts < PasskeyEmailCodeLimits.MaxAttempts && c.ExpiresAt >= now)
            .ExecuteDeleteAsync();
        if (spent == 1) return true;

        // Any other answer is a miss against the code, counted in one statement so that misses made
        // at once all count. No code for the address updates no row.
        await ctx.PasskeyEmailCodes
            .Where(c => c.Email == email)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.Attempts, c => c.Attempts + 1));
        return false;
    }
}
