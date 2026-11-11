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
        var codeExpiry = expiresAt.ToUnixTimeSeconds();

        await using var ctx = factory.CreateDbContext();

        // As EfCoreMagicLinkStore.TryCountSendAsync: each step is one statement that decides and writes,
        // and the loop covers the row being created, or its window ending, between two steps.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            // In the window with a send to spare: count one and keep the new code.
            var counted = await ctx.PasskeyEmailCodes
                .Where(c => c.Email == email && c.WindowStartsAt > windowFloor && c.Sends < limit.MaxSends)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(c => c.Sends, c => c.Sends + 1)
                    .SetProperty(c => c.CodeHash, codeHash)
                    .SetProperty(c => c.Attempts, 0)
                    .SetProperty(c => c.ExpiresAt, codeExpiry));
            if (counted == 1) return true;

            // The window is over: start another with this send.
            var restarted = await ctx.PasskeyEmailCodes
                .Where(c => c.Email == email && c.WindowStartsAt <= windowFloor)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(c => c.Sends, 1)
                    .SetProperty(c => c.WindowStartsAt, now)
                    .SetProperty(c => c.CodeHash, codeHash)
                    .SetProperty(c => c.Attempts, 0)
                    .SetProperty(c => c.ExpiresAt, codeExpiry));
            if (restarted == 1) return true;

            var row = await ctx.PasskeyEmailCodes.AsNoTracking().FirstOrDefaultAsync(c => c.Email == email);
            if (row is not null)
            {
                if (row.WindowStartsAt > windowFloor && row.Sends >= limit.MaxSends)
                    return false;
                continue;
            }

            ctx.PasskeyEmailCodes.Add(new PasskeyEmailCodeRow
            {
                Email = email, Sends = 1, WindowStartsAt = now, CodeHash = codeHash, Attempts = 0, ExpiresAt = codeExpiry,
            });
            try
            {
                await ctx.SaveChangesAsync();
                return true;
            }
            catch (DbUpdateException ex) when (EfCoreUserStore.IsUniqueConstraintViolation(ex))
            {
                ctx.ChangeTracker.Clear();
            }
        }

        throw new InvalidOperationException($"Could not store an email code for '{email}': its row kept changing.");
    }

    public async Task<bool> ConsumeEmailCodeAsync(string email, string codeHash)
    {
        await using var ctx = factory.CreateDbContext();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        // The try is taken first, in one statement that only succeeds while the code has tries left. However
        // many guesses arrive at once, at most MaxAttempts of them get to look at the code: checking the
        // code first and counting the miss afterwards would let every guess that started together see
        // a count still below the limit. No code for the address, an expired one, or one with no tries
        // left takes no try, and is refused without looking at the guess.
        var taken = await ctx.PasskeyEmailCodes
            .Where(c => c.Email == email && c.Attempts < PasskeyEmailCodeLimits.MaxAttempts && c.ExpiresAt >= now)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.Attempts, c => c.Attempts + 1));
        if (taken != 1) return false;

        // A matching code is spent by one DELETE statement that only one caller can win. A miss stays
        // counted: it already took its try.
        var spent = await ctx.PasskeyEmailCodes
            .Where(c => c.Email == email && c.CodeHash == codeHash)
            .ExecuteDeleteAsync();
        return spent == 1;
    }
}
