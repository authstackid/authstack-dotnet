using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreAuditStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackAuditStore
{
    public async Task RecordAsync(AuditEntry entry, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        ctx.AuditEntries.Add(new AuditEntryRow
        {
            UserId = entry.UserId,
            ActorId = entry.ActorId,
            Action = entry.Action,
            Detail = entry.Detail,
            CreatedAt = entry.CreatedAt,
        });
        await ctx.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<AuditEntry>> GetForUserAsync(string userId, int limit = 50, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        var rows = await ctx.AuditEntries
            .Where(a => a.UserId == userId)
            .OrderByDescending(a => a.CreatedAt)
            .Take(limit)
            .ToListAsync(ct);

        return rows.Select(r => new AuditEntry(r.UserId, r.ActorId, r.Action, r.Detail, r.CreatedAt)).ToList();
    }
}
