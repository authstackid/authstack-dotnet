using System.Security.Cryptography;
using System.Text;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoMagicLinkStore(DynamoAuthDb db) : IAuthStackMagicLinkStore
{
    private string TokensTable => $"{db.TablePrefix}authstack-magic-tokens";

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
                TableName        = TokensTable,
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

    public async Task<bool> TryCountSendAsync(string email, SendLimitOptions limit)
    {
        // The counter is an item of the tokens table, so no table is added to the ones apps create.
        // Its key starts "send#" and carries a hash of the email, like the users table's "uhash#"
        // sentinel: a token hash is plain hex, so the two never meet, and the address stays out of
        // CloudTrail and DynamoDB Streams.
        var now = DateTimeOffset.UtcNow;
        var windowFloor = now.Subtract(limit.Window).ToUnixTimeSeconds();
        var key = new Dictionary<string, AttributeValue>
        {
            ["tokenHash"] = new() { S = "send#" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(email))).ToLowerInvariant() }
        };

        // Within the window and under the limit: count the send.
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = TokensTable,
                Key = key,
                UpdateExpression = "ADD sends :one",
                ConditionExpression = "attribute_exists(tokenHash) AND windowStartsAt > :floor AND sends < :max",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":one"]   = new() { N = "1" },
                    [":floor"] = new() { N = windowFloor.ToString() },
                    [":max"]   = new() { N = limit.MaxSends.ToString() },
                },
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            // No counter, a window that has run out, or a window at its limit — told apart below.
        }

        // No counter, or a window that has run out: start a new window with this send. The item
        // expires with its window; the condition does not rely on that, since TTL eviction can lag.
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = TokensTable,
                Item = new Dictionary<string, AttributeValue>(key)
                {
                    ["sends"]          = new() { N = "1" },
                    ["windowStartsAt"] = new() { N = now.ToUnixTimeSeconds().ToString() },
                    ["ttl"]            = new() { N = now.Add(limit.Window).ToUnixTimeSeconds().ToString() },
                },
                ConditionExpression = "attribute_not_exists(tokenHash) OR windowStartsAt <= :floor",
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
}
