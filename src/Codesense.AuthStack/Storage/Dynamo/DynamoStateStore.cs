using Amazon.DynamoDBv2.Model;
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

    public async Task PendAsync(string stateToken, string email, string? displayName, string provider)
    {
        var entity = await db.GetAsync<StateEntity>(stateToken);
        if (entity is null) return;

        entity.Email = email;
        entity.DisplayName = displayName;
        entity.Provider = provider;
        await db.SaveAsync(entity);
    }

    public async Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null)
    {
        var entity = await db.GetAsync<StateEntity>(stateToken);
        if (entity is null) return;

        entity.UserId = userId;
        entity.SessionId = sessionId;
        entity.RedirectUrl = redirectUrl;
        await db.SaveAsync(entity);
    }

    public Task DeleteAsync(string stateToken) =>
        db.DeleteAsync<StateEntity>(stateToken);

    public async Task MarkEmailRevealedAsync(string stateToken)
    {
        // UpdateItem rather than read-modify-write to avoid a lost-update race between concurrent
        // /exchange calls for the same registration_required nonce.
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = $"{db.TablePrefix}auth-states",
                Key = new Dictionary<string, AttributeValue>
                {
                    ["stateToken"] = new AttributeValue { S = stateToken }
                },
                UpdateExpression = "SET isEmailRevealed = :t",
                ConditionExpression = "attribute_exists(stateToken)",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":t"] = new AttributeValue { BOOL = true }
                }
            });
        }
        catch (ConditionalCheckFailedException) { }
    }

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        // Raw PutItem with ConditionExpression is the only truly atomic check-and-set in DynamoDB.
        // DynamoDBContext.SaveAsync has no conditional-write support, so we bypass the ORM here.
        // The "jti:" prefix prevents collisions with real state tokens (which are never prefixed).
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(5); // TTL matches JWT lifetime, not state TTL
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = $"{db.TablePrefix}auth-states",
                Item = new Dictionary<string, AttributeValue>
                {
                    ["stateToken"] = new AttributeValue { S = $"jti:{jti}" },
                    ["ttl"] = new AttributeValue { N = expiresAt.ToUnixTimeSeconds().ToString() },
                    ["createdAt"] = new AttributeValue { S = DateTimeOffset.UtcNow.ToString("O") }
                },
                ConditionExpression = "attribute_not_exists(stateToken)"
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    private static AuthStackState ToModel(StateEntity e) => new()
    {
        StateToken = e.StateToken,
        UserId = e.UserId,
        SessionId = e.SessionId,
        Email = e.Email,
        DisplayName = e.DisplayName,
        Provider = e.Provider,
        RedirectUrl = e.RedirectUrl,
        IsEmailRevealed = e.IsEmailRevealed,
        ExpiresAt = e.ExpiresAt,
        Ttl = e.Ttl,
        CreatedAt = e.CreatedAt
    };
}
