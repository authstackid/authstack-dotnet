using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreUserStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackUserStore, IAuthStackUserQuery
{
    public async Task<AuthStackUser?> GetAsync(string userId)
    {
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.Users.FindAsync(userId);
        return row is null ? null : ToModel(row);
    }

    public async Task<AuthStackUser?> GetByEmailAsync(string email)
    {
        await using var ctx = factory.CreateDbContext();
        var normalized = email.ToLowerInvariant();
        var row = await ctx.Users.FirstOrDefaultAsync(u => u.Email == normalized);
        return row is null ? null : ToModel(row);
    }

    public async Task SaveAsync(AuthStackUser user)
    {
        await using var ctx = factory.CreateDbContext();
        var normalized = user.Email.ToLowerInvariant();
        var existing = await ctx.Users.FindAsync(user.UserId);
        if (existing is null)
        {
            ctx.Users.Add(new UserRow
            {
                UserId = user.UserId,
                Email = normalized,
                Name = user.Name,
                CreatedAt = user.CreatedAt,
                LastLoginAt = user.LastLoginAt,
                LockedAt = user.LockedAt,
                LockedBy = user.LockedBy,
                LockReason = user.LockReason,
                Identities = ProviderIdentitiesText.ToText(user.Identities)
            });
        }
        else
        {
            existing.Email = normalized;
            existing.Name = user.Name;
            existing.LastLoginAt = user.LastLoginAt;
            existing.LockedAt = user.LockedAt;
            existing.LockedBy = user.LockedBy;
            existing.LockReason = user.LockReason;
            existing.Identities = ProviderIdentitiesText.ToText(user.Identities);
        }
        await ctx.SaveChangesAsync();
    }

    public async Task RecordSignInAsync(AuthStackUser user)
    {
        await using var ctx = factory.CreateDbContext();
        var identities = ProviderIdentitiesText.ToText(user.Identities);
        await ctx.Users
            .Where(u => u.UserId == user.UserId)
            .ExecuteUpdateAsync(set => set
                .SetProperty(u => u.LastLoginAt, user.LastLoginAt)
                .SetProperty(u => u.Identities, identities));
    }

    public async Task<AuthStackUser> CreateAsync(AuthStackUser user)
    {
        await using var ctx = factory.CreateDbContext();
        var normalized = user.Email.ToLowerInvariant();
        ctx.Users.Add(new UserRow
        {
            UserId = user.UserId,
            Email = normalized,
            Name = user.Name,
            CreatedAt = user.CreatedAt,
            LastLoginAt = user.LastLoginAt,
            Identities = ProviderIdentitiesText.ToText(user.Identities)
        });
        try
        {
            await ctx.SaveChangesAsync();
        }
        catch (DbUpdateException ex) when (IsUniqueConstraintViolation(ex))
        {
            throw new InvalidOperationException($"A user with email '{normalized}' already exists.");
        }
        return new AuthStackUser
        {
            UserId = user.UserId,
            Email = normalized,
            Name = user.Name,
            CreatedAt = user.CreatedAt,
            LastLoginAt = user.LastLoginAt,
            Identities = user.Identities
        };
    }

    internal static bool IsUniqueConstraintViolation(DbUpdateException ex)
    {
        var inner = ex.InnerException;
        if (inner is null) return false;

        // SQLite: SQLITE_CONSTRAINT = 19. In concurrent scenarios the message may read
        // "not an error" rather than "UNIQUE constraint failed: ..." so check the code directly.
        if (inner.GetType().Name == "SqliteException")
        {
            var code = inner.GetType().GetProperty("SqliteErrorCode")?.GetValue(inner);
            return code is 19;
        }

        var msg = inner.Message;
        return msg.Contains("UNIQUE", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("duplicate key", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("Duplicate entry", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("constraint failed", StringComparison.OrdinalIgnoreCase);
    }

    public async Task<UserPage> ListNewestFirstAsync(string? cursor, int pageSize = 25)
    {
        await using var ctx = factory.CreateDbContext();
        // Keyset, not offset: comparing CreatedAt against the previous page's last row instead of
        // skipping a row count keeps a page stable while other users are being created.
        var query = cursor is null
            ? ctx.Users.AsQueryable()
            : ctx.Users.Where(u => u.CreatedAt.CompareTo(cursor) < 0);

        var rows = await query
            .OrderByDescending(u => u.CreatedAt)
            .Take(pageSize + 1)
            .ToListAsync();

        var hasMore = rows.Count > pageSize;
        var page = rows.Take(pageSize).ToList();
        var nextCursor = hasMore ? page[^1].CreatedAt : null;
        return new UserPage(page.Select(ToModel).ToList(), nextCursor);
    }

    public Task<AuthStackUser?> FindByEmailAsync(string email) => GetByEmailAsync(email);

    public Task<AuthStackUser?> FindByIdAsync(string userId) => GetAsync(userId);

    private static AuthStackUser ToModel(UserRow row) => new()
    {
        UserId = row.UserId,
        Email = row.Email,
        Name = row.Name,
        CreatedAt = row.CreatedAt,
        LastLoginAt = row.LastLoginAt,
        LockedAt = row.LockedAt,
        LockedBy = row.LockedBy,
        LockReason = row.LockReason,
        Identities = ProviderIdentitiesText.FromText(row.Identities)
    };
}
