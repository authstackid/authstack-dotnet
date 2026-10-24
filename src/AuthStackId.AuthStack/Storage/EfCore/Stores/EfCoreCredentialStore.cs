using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreCredentialStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackCredentialStore
{
    public async Task CreateAsync(PasskeyCredential credential)
    {
        await using var ctx = factory.CreateDbContext();
        ctx.PasskeyCredentials.Add(new PasskeyCredentialRow
        {
            CredentialId = credential.CredentialId,
            UserId = credential.UserId,
            PublicKey = credential.PublicKey,
            Aaguid = credential.Aaguid,
            DeviceName = credential.DeviceName,
            SignCount = credential.SignCount,
            CreatedAt = credential.CreatedAt,
            LastUsedAt = credential.LastUsedAt,
        });
        try
        {
            await ctx.SaveChangesAsync();
        }
        catch (DbUpdateException ex) when (EfCoreUserStore.IsUniqueConstraintViolation(ex))
        {
            throw new InvalidOperationException($"Passkey credential '{credential.CredentialId}' already exists.", ex);
        }
    }

    public async Task<PasskeyCredential?> GetAsync(string credentialId)
    {
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.PasskeyCredentials.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CredentialId == credentialId);
        return row is null ? null : ToModel(row);
    }

    public async Task<IReadOnlyList<PasskeyCredential>> GetForUserAsync(string userId)
    {
        await using var ctx = factory.CreateDbContext();
        var rows = await ctx.PasskeyCredentials.AsNoTracking()
            .Where(c => c.UserId == userId)
            .OrderBy(c => c.CreatedAt)
            .ToListAsync();
        return rows.Select(ToModel).ToList();
    }

    public async Task UpdateSignCountAsync(string credentialId, long signCount, string lastUsedAt)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.PasskeyCredentials
            .Where(c => c.CredentialId == credentialId)
            .ExecuteUpdateAsync(s => s
                .SetProperty(c => c.SignCount, signCount)
                .SetProperty(c => c.LastUsedAt, lastUsedAt));
    }

    public async Task RenameAsync(string credentialId, string deviceName)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.PasskeyCredentials
            .Where(c => c.CredentialId == credentialId)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.DeviceName, deviceName));
    }

    public async Task DeleteAsync(string credentialId)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.PasskeyCredentials.Where(c => c.CredentialId == credentialId).ExecuteDeleteAsync();
    }

    private static PasskeyCredential ToModel(PasskeyCredentialRow row) => new()
    {
        CredentialId = row.CredentialId,
        UserId = row.UserId,
        PublicKey = row.PublicKey,
        Aaguid = row.Aaguid,
        DeviceName = row.DeviceName,
        SignCount = row.SignCount,
        CreatedAt = row.CreatedAt,
        LastUsedAt = row.LastUsedAt,
    };
}
