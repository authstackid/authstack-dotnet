using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoCredentialStore(DynamoAuthDb db) : IAuthStackCredentialStore
{
    private string TableName => $"{db.TablePrefix}authstack-passkey-credentials";

    public async Task CreateAsync(PasskeyCredential credential)
    {
        // A raw PutItem rather than the context's SaveAsync, which would silently overwrite: the
        // condition is what makes a reused credential ID fail instead of replacing someone's key.
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = TableName,
                Item = new Dictionary<string, AttributeValue>
                {
                    ["credentialId"] = new() { S = credential.CredentialId },
                    ["userId"]       = new() { S = credential.UserId },
                    ["publicKey"]    = new() { S = credential.PublicKey },
                    ["aaguid"]       = new() { S = credential.Aaguid },
                    ["deviceName"]   = new() { S = credential.DeviceName },
                    ["signCount"]    = new() { N = credential.SignCount.ToString() },
                    ["createdAt"]    = new() { S = credential.CreatedAt },
                    ["lastUsedAt"]   = new() { S = credential.LastUsedAt },
                },
                ConditionExpression = "attribute_not_exists(credentialId)",
            });
        }
        catch (ConditionalCheckFailedException)
        {
            throw new InvalidOperationException($"Passkey credential '{credential.CredentialId}' already exists.");
        }
    }

    public async Task<PasskeyCredential?> GetAsync(string credentialId)
    {
        var entity = await db.GetAsync<PasskeyCredentialEntity>(credentialId);
        return entity is null ? null : ToModel(entity);
    }

    public async Task<IReadOnlyList<PasskeyCredential>> GetForUserAsync(string userId)
    {
        var entities = await db.QueryIndexAsync<PasskeyCredentialEntity>("userId-index", "userId", userId);
        return entities
            .Select(ToModel)
            .OrderBy(c => c.CreatedAt, StringComparer.Ordinal)
            .ToList();
    }

    public async Task UpdateSignCountAsync(string credentialId, long signCount, string lastUsedAt)
    {
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = TableName,
                Key = new Dictionary<string, AttributeValue> { ["credentialId"] = new() { S = credentialId } },
                UpdateExpression = "SET signCount = :count, lastUsedAt = :used",
                // Without the condition an update would create a stub item for a credential removed
                // while this sign-in was in flight.
                ConditionExpression = "attribute_exists(credentialId)",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":count"] = new() { N = signCount.ToString() },
                    [":used"]  = new() { S = lastUsedAt },
                },
            });
        }
        catch (ConditionalCheckFailedException)
        {
            // Removed meanwhile — nothing to record against.
        }
    }

    public async Task RenameAsync(string credentialId, string deviceName)
    {
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = TableName,
                Key = new Dictionary<string, AttributeValue> { ["credentialId"] = new() { S = credentialId } },
                UpdateExpression = "SET deviceName = :name",
                // As in UpdateSignCountAsync: no stub item for a credential removed meanwhile.
                ConditionExpression = "attribute_exists(credentialId)",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":name"] = new() { S = deviceName } },
            });
        }
        catch (ConditionalCheckFailedException)
        {
            // Removed meanwhile — nothing to name.
        }
    }

    public Task DeleteAsync(string credentialId) =>
        db.DeleteAsync<PasskeyCredentialEntity>(credentialId);

    private static PasskeyCredential ToModel(PasskeyCredentialEntity e) => new()
    {
        CredentialId = e.CredentialId,
        UserId = e.UserId,
        PublicKey = e.PublicKey,
        Aaguid = e.Aaguid,
        DeviceName = e.DeviceName,
        SignCount = e.SignCount,
        CreatedAt = e.CreatedAt,
        LastUsedAt = e.LastUsedAt,
    };
}
