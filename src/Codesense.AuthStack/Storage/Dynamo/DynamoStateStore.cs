using Codesense.AuthStack.Models;
using Codesense.AuthStack.Storage.Dynamo.Entities;

namespace Codesense.AuthStack.Storage.Dynamo;

internal class DynamoStateStore(DynamoAuthDb db) : IAuthStackStateStore
{
    private const int TtlMinutes = 10;

    public async Task CreateAsync(string stateToken)
    {
        // Check for existing state token to prevent duplicate/replay attacks
        var existing = await db.GetAsync<StateEntity>(stateToken);
        if (existing is not null)
            throw new InvalidOperationException($"State token '{stateToken}' already exists. Possible duplicate or replay attempt.");
        
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(TtlMinutes);
        var entity = new StateEntity
        {
            StateToken = stateToken,
            ExpiresAt = expiresAt.ToString("O"),
            Ttl = expiresAt.ToUnixTimeSeconds(),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        await db.SaveAsync(entity);
    }

    public async Task<AuthStackState?> GetAsync(string stateToken)
    {
        var entity = await db.GetAsync<StateEntity>(stateToken);
        return entity is null ? null : ToModel(entity);
    }

    public async Task CompleteAsync(string stateToken, string userId, string refreshToken)
    {
        var entity = await db.GetAsync<StateEntity>(stateToken);
        if (entity is null) return;

        entity.UserId = userId;
        entity.RefreshToken = refreshToken;
        await db.SaveAsync(entity);
    }

    public Task DeleteAsync(string stateToken) =>
        db.DeleteAsync<StateEntity>(stateToken);

    private static AuthStackState ToModel(StateEntity e) => new()
    {
        StateToken = e.StateToken,
        UserId = e.UserId,
        RefreshToken = e.RefreshToken,
        ExpiresAt = e.ExpiresAt,
        Ttl = e.Ttl,
        CreatedAt = e.CreatedAt
    };
}
