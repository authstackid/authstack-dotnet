using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Models;
using Codesense.AuthStack.Storage.Dynamo.Entities;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Storage.Dynamo;

internal class DynamoSessionStore(DynamoAuthDb db, IOptions<AuthStackOptions> options) : IAuthStackSessionStore
{
    private readonly int _refreshTokenDays = options.Value.RefreshTokenDays;

    public async Task<AuthStackSession> CreateAsync(string userId, string sessionId, string refreshToken, string provider)
    {
        var AuthStackSession = new AuthStackSession
        {
            SessionId = sessionId,
            RefreshToken = refreshToken,
            UserId = userId,
            Provider = provider,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(_refreshTokenDays).ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        await db.SaveAsync(ToEntity(AuthStackSession));
        return AuthStackSession;
    }

    public async Task<AuthStackSession?> GetAsync(string sessionId)
    {
        var entity = await db.GetAsync<SessionEntity>(sessionId);
        return entity is null ? null : ToModel(entity);
    }

    public async Task MarkRotatedAsync(string sessionId)
    {
        var entity = await db.GetAsync<SessionEntity>(sessionId);
        if (entity is null) return;
        entity.IsRotated = true;
        // Short detection window: if the attacker replays within 5 minutes, cascade-revoke is triggered.
        entity.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5).ToString("O");
        await db.SaveAsync(entity);
    }

    public async Task DeleteAllForUserAsync(string userId)
    {
        // Queries the userId-index GSI to enumerate all sessions (live + tombstones) for this user.
        var sessions = await db.QueryIndexAsync<SessionEntity>("userId-index", "userId", userId);
        foreach (var s in sessions)
            await db.DeleteAsync<SessionEntity>(s.SessionId);
    }

    public Task DeleteAsync(string sessionId) =>
        db.DeleteAsync<SessionEntity>(sessionId);

    private static AuthStackSession ToModel(SessionEntity e) => new()
    {
        SessionId = e.SessionId,
        RefreshToken = e.RefreshToken,
        UserId = e.UserId,
        Provider = e.Provider,
        ExpiresAt = e.ExpiresAt,
        CreatedAt = e.CreatedAt,
        IsRotated = e.IsRotated,
    };

    private static SessionEntity ToEntity(AuthStackSession s) => new()
    {
        SessionId = s.SessionId,
        RefreshToken = s.RefreshToken,
        UserId = s.UserId,
        Provider = s.Provider,
        ExpiresAt = s.ExpiresAt,
        CreatedAt = s.CreatedAt,
        IsRotated = s.IsRotated,
    };
}
