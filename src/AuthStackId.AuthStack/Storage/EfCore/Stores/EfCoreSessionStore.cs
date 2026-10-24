using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreSessionStore(
    IDbContextFactory<AuthStackDbContext> factory,
    IOptions<AuthStackOptions> authOptions,
    IOptions<EfCoreOptions> efOptions) : IAuthStackSessionStore, IAuthStackSessionQuery
{
    private readonly int _sessionIdleMinutes = authOptions.Value.SessionIdleMinutes;
    private readonly TimeSpan _tombstoneTtl = efOptions.Value.RotationTombstoneTtl;

    public async Task<AuthStackSession> CreateAsync(string userId, string sessionId, string provider, string loginAt, string? credentialId = null)
    {
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(_sessionIdleMinutes);
        await using var ctx = factory.CreateDbContext();
        ctx.Sessions.Add(new SessionRow
        {
            SessionId = sessionId,
            UserId = userId,
            Provider = provider,
            LoginAt = loginAt,
            CredentialId = credentialId,
            ExpiresAt = expiresAt.ToUnixTimeSeconds(),
            CreatedAt = now.ToString("O")
        });
        await ctx.SaveChangesAsync();
        return new AuthStackSession
        {
            SessionId = sessionId,
            UserId = userId,
            Provider = provider,
            LoginAt = loginAt,
            CredentialId = credentialId,
            ExpiresAt = expiresAt.ToString("O"),
            CreatedAt = now.ToString("O")
        };
    }

    public async Task<AuthStackSession?> GetAsync(string sessionId)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.Sessions
            .FirstOrDefaultAsync(s => s.SessionId == sessionId && s.ExpiresAt > now);
        return row is null ? null : ToModel(row);
    }

    public async Task<bool> MarkRotatedAsync(string sessionId, string successorSessionId)
    {
        await using var ctx = factory.CreateDbContext();
        var now = DateTimeOffset.UtcNow;
        var tombstone = now.Add(_tombstoneTtl).ToUnixTimeSeconds();
        var rows = await ctx.Sessions
            .Where(s => s.SessionId == sessionId && !s.IsRotated)
            .ExecuteUpdateAsync(s => s
                .SetProperty(e => e.IsRotated, true)
                .SetProperty(e => e.SuccessorSessionId, successorSessionId)
                .SetProperty(e => e.RotatedAt, now.ToString("O"))
                .SetProperty(e => e.ExpiresAt, tombstone));
        return rows > 0;
    }

    public async Task DeleteAllForUserAsync(string userId)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.Sessions.Where(s => s.UserId == userId).ExecuteDeleteAsync();
    }

    public async Task DeleteAllForCredentialAsync(string userId, string credentialId)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.Sessions.Where(s => s.UserId == userId && s.CredentialId == credentialId).ExecuteDeleteAsync();
    }

    public async Task DeleteAsync(string sessionId)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.Sessions.Where(s => s.SessionId == sessionId).ExecuteDeleteAsync();
    }

    public async Task<IReadOnlyList<AuthStackSession>> GetActiveSessionsAsync(string userId)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        var rows = await ctx.Sessions
            .Where(s => s.UserId == userId && !s.IsRotated && s.ExpiresAt > now)
            .OrderByDescending(s => s.LoginAt)
            .ToListAsync();
        return rows.Select(ToModel).ToList();
    }

    private static AuthStackSession ToModel(SessionRow row) => new()
    {
        SessionId = row.SessionId,
        UserId = row.UserId,
        Provider = row.Provider,
        LoginAt = row.LoginAt,
        CredentialId = row.CredentialId,
        ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(row.ExpiresAt).ToString("O"),
        CreatedAt = row.CreatedAt,
        IsRotated = row.IsRotated,
        SuccessorSessionId = row.SuccessorSessionId,
        RotatedAt = row.RotatedAt,
    };
}
