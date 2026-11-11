using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoChallengeStore(DynamoAuthDb db) : IAuthStackChallengeStore
{
    private string ChallengesTable => $"{db.TablePrefix}authstack-passkey-challenges";
    private string CodesTable => $"{db.TablePrefix}authstack-passkey-email-codes";

    public Task CreateAsync(PasskeyChallenge challenge) =>
        db.SaveAsync(new PasskeyChallengeEntity
        {
            ChallengeId = challenge.ChallengeId,
            Challenge = challenge.Challenge,
            UserId = challenge.UserId,
            Email = challenge.Email,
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
                Email = item.TryGetValue("email", out var email) ? email.S : null,
                ExpiresAt = item["expiresAt"].S,
                Ttl = long.Parse(item["ttl"].N),
            };
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }

    public async Task<bool> PutEmailCodeAsync(string email, string codeHash, DateTimeOffset expiresAt, SendLimitOptions limit)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var windowFloor = DateTimeOffset.UtcNow.Subtract(limit.Window).ToUnixTimeSeconds();
        var codeExpiresAt = expiresAt.ToUnixTimeSeconds();
        // DynamoDB's TTL deletes the item that holds the window, and with it the window. The window
        // and the code's expiry are enforced by the conditions below, so the TTL only has to come
        // after both: a window that began now ends at now + Window, and one begun earlier ends sooner.
        var ttl = Math.Max(codeExpiresAt, now + (long)limit.Window.TotalSeconds);
        var key = new Dictionary<string, AttributeValue> { ["email"] = new() { S = email } };

        // Within the window and under the limit: replace the code and count the send.
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = CodesTable,
                Key = key,
                UpdateExpression = "SET codeHash = :hash, attempts = :zero, codeExpiresAt = :exp, #ttl = :ttl ADD sends :one",
                ConditionExpression = "attribute_exists(email) AND windowStartsAt > :floor AND sends < :max",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#ttl"] = "ttl" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":hash"]  = new() { S = codeHash },
                    [":zero"]  = new() { N = "0" },
                    [":one"]   = new() { N = "1" },
                    [":exp"]   = new() { N = codeExpiresAt.ToString() },
                    [":ttl"]   = new() { N = ttl.ToString() },
                    [":floor"] = new() { N = windowFloor.ToString() },
                    [":max"]   = new() { N = limit.MaxSends.ToString() },
                },
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            // No code yet, a window that has run out, or a window at its limit — told apart below.
        }

        // No code, or a window that has run out: start a new window with this code.
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = CodesTable,
                Item = new Dictionary<string, AttributeValue>
                {
                    ["email"]          = new() { S = email },
                    ["codeHash"]       = new() { S = codeHash },
                    ["attempts"]       = new() { N = "0" },
                    ["sends"]          = new() { N = "1" },
                    ["windowStartsAt"] = new() { N = now.ToString() },
                    ["codeExpiresAt"]  = new() { N = codeExpiresAt.ToString() },
                    ["ttl"]            = new() { N = ttl.ToString() },
                },
                ConditionExpression = "attribute_not_exists(email) OR windowStartsAt <= :floor",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":floor"] = new() { N = windowFloor.ToString() },
                },
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    public async Task<bool> ConsumeEmailCodeAsync(string email, string codeHash)
    {
        var key = new Dictionary<string, AttributeValue> { ["email"] = new() { S = email } };

        // Take the try before looking at the guess. The condition counts the try only while the code
        // exists, is unexpired and has tries left, so a guess that finds none is refused unseen. Checking
        // the code first and counting a miss afterwards let every guess that started together see a count
        // still under the limit, so a burst got more than MaxAttempts looks at the code.
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = CodesTable,
                Key = key,
                UpdateExpression = "ADD attempts :one",
                ConditionExpression = "attribute_exists(email) AND attempts < :max AND codeExpiresAt >= :now",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":one"] = new() { N = "1" },
                    [":max"] = new() { N = PasskeyEmailCodeLimits.MaxAttempts.ToString() },
                    [":now"] = new() { N = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString() },
                },
            });
        }
        catch (ConditionalCheckFailedException)
        {
            // No code, an expired one, or no tries left.
            return false;
        }

        // With a try in hand, spend the code if the guess is right. Only one delete can succeed.
        try
        {
            await db.RawClient.DeleteItemAsync(new DeleteItemRequest
            {
                TableName = CodesTable,
                Key = key,
                ConditionExpression = "codeHash = :hash",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":hash"] = new() { S = codeHash },
                },
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            // A wrong guess, or the code was spent or replaced since the try was taken.
            return false;
        }
    }
}
