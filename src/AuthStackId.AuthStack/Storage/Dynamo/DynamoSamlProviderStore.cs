using System.Globalization;
using Amazon.DynamoDBv2.Model;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Table <c>{prefix}authstack-saml-providers</c>: partition key <c>id</c>, a string. An item has
/// the provider's version, a number the conditions compare, and its JSON in <c>data</c>. No TTL: the
/// providers are kept for good.</summary>
internal class DynamoSamlProviderStore(DynamoAuthDb db) : IAuthStackSamlProviderStore
{
    private string TableName => db.TablePrefix + "authstack-saml-providers";

    public async Task<StoredSamlProvider?> GetAsync(string id, CancellationToken ct = default)
    {
        var response = await db.RawClient.GetItemAsync(new GetItemRequest
        {
            TableName = TableName,
            Key = Key(id),
            ConsistentRead = true,
        }, ct);
        return Read(response.Item);
    }

    public async Task<IReadOnlyList<StoredSamlProvider>> ListAsync(CancellationToken ct = default)
    {
        var providers = new List<StoredSamlProvider>();
        Dictionary<string, AttributeValue>? start = null;
        do
        {
            var response = await db.RawClient.ScanAsync(new ScanRequest
            {
                TableName = TableName,
                ConsistentRead = true,
                ExclusiveStartKey = start,
            }, ct);
            providers.AddRange(response.Items.Select(Read).OfType<StoredSamlProvider>());
            start = response.LastEvaluatedKey is { Count: > 0 } last ? last : null;
        } while (start is not null);
        return providers;
    }

    public async Task<StoredSamlProvider?> CreateAsync(StoredSamlProvider provider, CancellationToken ct = default)
    {
        var stored = provider with { Version = 1 };
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = TableName,
                Item = Item(stored),
                ConditionExpression = "attribute_not_exists(#id)",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#id"] = "id" },
            }, ct);
            return stored;
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }

    public async Task<StoredSamlProvider?> UpdateAsync(StoredSamlProvider changed, CancellationToken ct = default)
    {
        var stored = changed with { Version = changed.Version + 1 };
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = TableName,
                Item = Item(stored),
                ConditionExpression = "#version = :read",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#version"] = "version" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":read"] = new() { N = Number(changed.Version) },
                },
            }, ct);
            return stored;
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }

    public async Task<bool> DeleteAsync(string id, CancellationToken ct = default)
    {
        var response = await db.RawClient.DeleteItemAsync(new DeleteItemRequest
        {
            TableName = TableName,
            Key = Key(id),
            ReturnValues = "ALL_OLD",
        }, ct);
        return response.Attributes is { Count: > 0 };
    }

    private static StoredSamlProvider? Read(Dictionary<string, AttributeValue>? item) =>
        item is { Count: > 0 } && item.TryGetValue("data", out var data) ? StoredSamlProviderJson.Read(data.S) : null;

    private static Dictionary<string, AttributeValue> Item(StoredSamlProvider provider)
    {
        var item = Key(provider.Id);
        item["version"] = new AttributeValue { N = Number(provider.Version) };
        item["data"] = new AttributeValue { S = StoredSamlProviderJson.Write(provider) };
        return item;
    }

    private static Dictionary<string, AttributeValue> Key(string id) => new()
    {
        ["id"] = new AttributeValue { S = id },
    };

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
}
