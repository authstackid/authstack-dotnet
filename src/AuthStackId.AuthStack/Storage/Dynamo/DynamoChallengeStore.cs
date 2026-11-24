using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoChallengeStore(DynamoAuthDb db) : IAuthStackChallengeStore
{
    private string ChallengesTable => $"{db.TablePrefix}authstack-passkey-challenges";

    public Task CreateAsync(PasskeyChallenge challenge) =>
        db.SaveAsync(new PasskeyChallengeEntity
        {
            ChallengeId = challenge.ChallengeId,
            Challenge = challenge.Challenge,
            UserId = challenge.UserId,
            ExpiresAt = challenge.ExpiresAt,
            Ttl = challenge.Ttl,
        });

    public async Task<PasskeyChallenge?> ConsumeAsync(string challengeId)
    {
        // Atomic fetch-and-delete, with expiry in the condition because TTL eviction can lag up to
        // ~48h — the same shape as DynamoMagicLinkStore.ConsumeAsync.
        try
        {
            var response = await db.RawClient.DeleteItemAsync(new DeleteItemRequest
            {
                TableName = ChallengesTable,
                Key = new Dictionary<string, AttributeValue> { ["challengeId"] = new() { S = challengeId } },
                ConditionExpression = "attribute_exists(challengeId) AND #ttl >= :now",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#ttl"] = "ttl" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":now"] = new() { N = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString() }
                },
                ReturnValues = "ALL_OLD",
            });

            var item = response.Attributes;
            if (!item.TryGetValue("challenge", out var challengeAttr))
                return null;

            return new PasskeyChallenge
            {
                ChallengeId = challengeId,
                Challenge = challengeAttr.S,
                UserId = item.TryGetValue("userId", out var userId) ? userId.S : null,
                ExpiresAt = item["expiresAt"].S,
                Ttl = long.Parse(item["ttl"].N),
            };
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }
}
