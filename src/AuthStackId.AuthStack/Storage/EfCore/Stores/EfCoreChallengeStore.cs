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
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(row.ExpiresAt).ToString("O"),
            Ttl = row.ExpiresAt,
        };
    }
}
