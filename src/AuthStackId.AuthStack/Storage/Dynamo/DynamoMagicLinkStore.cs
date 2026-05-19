using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoMagicLinkStore(DynamoAuthDb db) : IAuthStackMagicLinkStore
{
    public Task StoreAsync(MagicLinkToken token) =>
        db.SaveAsync(new MagicLinkTokenEntity
        {
            TokenHash = token.TokenHash,
            Email     = token.Email,
            ExpiresAt = token.ExpiresAt,
            Ttl       = token.Ttl,
        });

    public async Task<MagicLinkToken?> ConsumeAsync(string tokenHash)
    {
        // Atomic fetch-and-delete: DeleteItem with ReturnValues=ALL_OLD returns the item that was
        // deleted. The condition ensures the token exists and has not yet passed its TTL.
        // DynamoDB TTL eviction can lag up to ~48h, so we enforce expiry in the condition itself
        // rather than relying solely on TTL auto-deletion.
        // ConditionalCheckFailedException means not found, already consumed, or expired.
        try
        {
            var response = await db.RawClient.DeleteItemAsync(new DeleteItemRequest
            {
                TableName        = $"{db.TablePrefix}authstack-magic-tokens",
                Key              = new Dictionary<string, AttributeValue>
                {
                    ["tokenHash"] = new() { S = tokenHash }
                },
                ConditionExpression    = "attribute_exists(tokenHash) AND #ttl >= :now",
                ExpressionAttributeNames  = new Dictionary<string, string> { ["#ttl"] = "ttl" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":now"] = new() { N = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString() }
                },
                ReturnValues = "ALL_OLD",
            });

            if (!response.Attributes.TryGetValue("email", out var emailAttr))
                return null;

            return new MagicLinkToken
            {
                TokenHash = tokenHash,
                Email     = emailAttr.S,
                ExpiresAt = response.Attributes["expiresAt"].S,
                Ttl       = long.Parse(response.Attributes["ttl"].N),
            };
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }
}
