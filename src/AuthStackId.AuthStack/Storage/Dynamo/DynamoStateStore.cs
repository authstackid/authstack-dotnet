using Amazon.DynamoDBv2.DocumentModel;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoStateStore(DynamoAuthDb db) : IAuthStackStateStore
{
    private const int TtlMinutes = 10;

    public async Task CreateAsync(string stateToken, string? codeVerifier = null)
    {
        // Check for existing state token to prevent duplicate/replay attacks
        var existing = await db.GetAsync<StateEntity>(stateToken);
        if (existing is not null)
            throw new InvalidOperationException($"State token '{stateToken}' already exists. Possible duplicate or replay attempt.");

        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(TtlMinutes);
        var entity = new StateEntity
        {
            StateToken   = stateToken,
            CodeVerifier = codeVerifier,
            ExpiresAt    = expiresAt.ToString("O"),
            Ttl          = expiresAt.ToUnixTimeSeconds(),
            CreatedAt    = DateTimeOffset.UtcNow.ToString("O")
        };
        await db.SaveAsync(entity);
    }

    public async Task<AuthStackState?> GetAsync(string stateToken)
    {
        var entity = await db.GetAsync<StateEntity>(stateToken);
        if (entity is null) return null;

        // DynamoDB deletes an item some time after its TTL, often days, so a state can outlive its
        // 10 minutes. The expiry is enforced here, as in the other stores.
        if (!DateTimeOffset.TryParse(entity.ExpiresAt, out var expiresAt) || expiresAt <= DateTimeOffset.UtcNow)
            return null;

        return ToModel(entity);
    }

    public async Task<AuthStackState?> ConsumeAsync(string stateToken)
    {
        // DeleteItem with ReturnValues=ALL_OLD is DynamoDB's atomic fetch-and-delete: the condition
        // makes it fail for every caller but the one that removes the item.
        try
        {
            var response = await db.RawClient.DeleteItemAsync(new DeleteItemRequest
            {
                TableName = $"{db.TablePrefix}authstack-states",
                Key = new Dictionary<string, AttributeValue>
                {
                    ["stateToken"] = new AttributeValue { S = stateToken }
                },
                ConditionExpression = "attribute_exists(stateToken)",
                ReturnValues = "ALL_OLD",
            });

            var entity = db.Context.FromDocument<StateEntity>(Document.FromAttributeMap(response.Attributes));

            // The item is gone either way, but a state past its expiry is not handed over:
            // DynamoDB deletes it only some time after its TTL (see GetAsync).
            if (!DateTimeOffset.TryParse(entity.ExpiresAt, out var expiresAt) || expiresAt <= DateTimeOffset.UtcNow)
                return null;

            return ToModel(entity);
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }

    public async Task PendAsync(string stateToken, string provider, AuthStackUserInfo info)
    {
        var entity = await db.GetAsync<StateEntity>(stateToken);
        if (entity is null) return;

        entity.Email = info.Email;
        entity.Name = info.Name;
        entity.Provider = provider;
        entity.Subject = info.Subject;
        entity.VerifiedBy = EmailVerificationText.ToText(info.VerifiedBy);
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
                TableName = $"{db.TablePrefix}authstack-states",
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
                TableName = $"{db.TablePrefix}authstack-states",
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
        StateToken      = e.StateToken,
        UserId          = e.UserId,
        SessionId       = e.SessionId,
        Email           = e.Email,
        Name            = e.Name,
        Provider        = e.Provider,
        Subject         = e.Subject,
        VerifiedBy      = EmailVerificationText.FromText(e.VerifiedBy),
        RedirectUrl     = e.RedirectUrl,
        IsEmailRevealed = e.IsEmailRevealed,
        CodeVerifier    = e.CodeVerifier,
        ExpiresAt       = e.ExpiresAt,
        Ttl             = e.Ttl,
        CreatedAt       = e.CreatedAt
    };
}
