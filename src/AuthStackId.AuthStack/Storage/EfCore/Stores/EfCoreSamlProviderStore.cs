using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

/// <summary>Table <c>saml_providers</c>, one row per provider, keyed by its id.</summary>
internal class EfCoreSamlProviderStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackSamlProviderStore
{
    public async Task<StoredSamlProvider?> GetAsync(string id, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        var data = await ctx.SamlProviders
            .Where(p => p.Id == id)
            .Select(p => p.Data)
            .SingleOrDefaultAsync(ct);
        return StoredSamlProviderJson.Read(data);
    }

    public async Task<IReadOnlyList<StoredSamlProvider>> ListAsync(CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        var rows = await ctx.SamlProviders.Select(p => p.Data).ToListAsync(ct);
        return rows.Select(StoredSamlProviderJson.Read).OfType<StoredSamlProvider>().ToList();
    }

    public async Task<StoredSamlProvider?> CreateAsync(StoredSamlProvider provider, CancellationToken ct = default)
    {
        var stored = provider with { Version = 1 };
        await using var ctx = factory.CreateDbContext();
        ctx.SamlProviders.Add(new SamlProviderRow
        {
            Id = stored.Id,
            Version = stored.Version,
            Data = StoredSamlProviderJson.Write(stored),
        });
        try
        {
            await ctx.SaveChangesAsync(ct);
            return stored;
        }
        catch (DbUpdateException ex) when (UniqueConstraint.IsViolation(ex))
        {
            return null;
        }
    }

    public async Task<StoredSamlProvider?> UpdateAsync(StoredSamlProvider changed, CancellationToken ct = default)
    {
        var stored = changed with { Version = changed.Version + 1 };
        var json = StoredSamlProviderJson.Write(stored);
        await using var ctx = factory.CreateDbContext();
        // One conditional update: the row is changed only while it is still at the version that was read.
        var updated = await ctx.SamlProviders
            .Where(p => p.Id == changed.Id && p.Version == changed.Version)
            .ExecuteUpdateAsync(p => p
                .SetProperty(x => x.Version, stored.Version)
                .SetProperty(x => x.Data, json), ct);
        return updated > 0 ? stored : null;
    }

    public async Task<bool> DeleteAsync(string id, CancellationToken ct = default)
    {
        await using var ctx = factory.CreateDbContext();
        return await ctx.SamlProviders.Where(p => p.Id == id).ExecuteDeleteAsync(ct) > 0;
    }
}
