using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreUserStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackUserStore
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
                Identities = ProviderIdentitiesText.ToText(user.Identities)
            });
        }
        else
        {
            existing.Email = normalized;
            existing.Name = user.Name;
            existing.LastLoginAt = user.LastLoginAt;
            existing.Identities = ProviderIdentitiesText.ToText(user.Identities);
        }
        await ctx.SaveChangesAsync();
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

    private static bool IsUniqueConstraintViolation(DbUpdateException ex)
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

    private static AuthStackUser ToModel(UserRow row) => new()
    {
        UserId = row.UserId,
        Email = row.Email,
        Name = row.Name,
        CreatedAt = row.CreatedAt,
        LastLoginAt = row.LastLoginAt,
        Identities = ProviderIdentitiesText.FromText(row.Identities)
    };
}
