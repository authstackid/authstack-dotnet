using System.Globalization;
using Amazon.DynamoDBv2.Model;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Table <c>{prefix}authstack-saml-attempts</c>: partition key <c>provider</c>, sort key
/// <c>slot</c>, both strings. A slot's item has the slot zero-padded to three digits (<c>007</c>), the
/// attempt's id, whether it is answered, and the attempt's JSON in <c>data</c>. The provider's counter
/// is the item with slot <c>next</c>. No TTL: the ring never grows past its size.</summary>
internal class DynamoSamlAttemptStore(DynamoAuthDb db) : IAuthStackSamlAttemptStore
{
    private const string CounterSlot = "next";

    private string TableName => db.TablePrefix + "authstack-saml-attempts";

    public async Task<int> NextSlotAsync(string provider, CancellationToken ct = default)
    {
        var response = await db.RawClient.UpdateItemAsync(new UpdateItemRequest
        {
            TableName = TableName,
            Key = Key(provider, CounterSlot),
            UpdateExpression = "ADD #counter :one",
            ExpressionAttributeNames = new Dictionary<string, string> { ["#counter"] = "counter" },
            ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":one"] = new() { N = "1" } },
            ReturnValues = "UPDATED_NEW",
        }, ct);
        var counter = long.Parse(response.Attributes["counter"].N, CultureInfo.InvariantCulture);
        return SamlAttemptRing.SlotOf(counter - 1);
    }

    public Task WriteAsync(int slot, SamlAttempt attempt, CancellationToken ct = default)
    {
        var item = Key(attempt.Provider, Slot(slot));
        item["attemptId"] = new AttributeValue { S = attempt.Id };
        item["answered"] = new AttributeValue { BOOL = attempt.Answer is not null };
        item["data"] = new AttributeValue { S = SamlAttemptJson.Write(attempt) };
        return db.RawClient.PutItemAsync(new PutItemRequest { TableName = TableName, Item = item }, ct);
    }

    public async Task<bool> AnswerAsync(
        string provider, int slot, string attemptId, SamlAnswer answer, CancellationToken ct = default)
    {
        if (await GetAsync(provider, slot, ct) is not { Answer: null } attempt || attempt.Id != attemptId)
            return false;
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = TableName,
                Key = Key(provider, Slot(slot)),
                UpdateExpression = "SET #answered = :true, #data = :data",
                // The slot may have been taken by a newer attempt, or answered, since it was read.
                ConditionExpression = "#attemptId = :id AND #answered = :false",
                ExpressionAttributeNames = new Dictionary<string, string>
                {
                    ["#attemptId"] = "attemptId", ["#answered"] = "answered", ["#data"] = "data",
                },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":id"] = new() { S = attemptId },
                    [":true"] = new() { BOOL = true },
                    [":false"] = new() { BOOL = false },
                    [":data"] = new() { S = SamlAttemptJson.Write(attempt with { Answer = answer }) },
                },
            }, ct);
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    public async Task<SamlAttempt?> GetAsync(string provider, int slot, CancellationToken ct = default)
    {
        var response = await db.RawClient.GetItemAsync(new GetItemRequest
        {
            TableName = TableName,
            Key = Key(provider, Slot(slot)),
            ConsistentRead = true,
        }, ct);
        return response.Item is { Count: > 0 } item && item.TryGetValue("data", out var data)
            ? SamlAttemptJson.Read(data.S)
            : null;
    }

    public async Task<IReadOnlyList<SamlAttempt>> ListAsync(string provider, CancellationToken ct = default)
    {
        var attempts = new List<SamlAttempt>();
        Dictionary<string, AttributeValue>? start = null;
        do
        {
            var response = await db.RawClient.QueryAsync(new QueryRequest
            {
                TableName = TableName,
                // The slots, not the counter: "000" to "199" sort below "next".
                KeyConditionExpression = "#provider = :provider AND #slot BETWEEN :first AND :last",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#provider"] = "provider", ["#slot"] = "slot" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":provider"] = new() { S = provider },
                    [":first"] = new() { S = Slot(0) },
                    [":last"] = new() { S = Slot(SamlAttemptRing.Size - 1) },
                },
                ExclusiveStartKey = start,
            }, ct);
            attempts.AddRange(response.Items
                .Select(item => item.TryGetValue("data", out var data) ? SamlAttemptJson.Read(data.S) : null)
                .OfType<SamlAttempt>());
            start = response.LastEvaluatedKey is { Count: > 0 } last ? last : null;
        } while (start is not null);
        return attempts;
    }

    /// <summary>Deletes the slots and the counter, in batches of 25, the most one request takes.</summary>
    public async Task DeleteAsync(string provider, CancellationToken ct = default)
    {
        var slots = Enumerable.Range(0, SamlAttemptRing.Size).Select(Slot).Append(CounterSlot);
        foreach (var batch in slots.Chunk(25))
        {
            var requests = batch
                .Select(slot => new WriteRequest { DeleteRequest = new DeleteRequest { Key = Key(provider, slot) } })
                .ToList();
            var pending = new Dictionary<string, List<WriteRequest>> { [TableName] = requests };
            while (pending.Count > 0)
            {
                var response = await db.RawClient.BatchWriteItemAsync(new BatchWriteItemRequest { RequestItems = pending }, ct);
                pending = response.UnprocessedItems ?? new Dictionary<string, List<WriteRequest>>();
            }
        }
    }

    private static Dictionary<string, AttributeValue> Key(string provider, string slot) => new()
    {
        ["provider"] = new AttributeValue { S = provider },
        ["slot"] = new AttributeValue { S = slot },
    };

    private static string Slot(int slot) => slot.ToString("D3", CultureInfo.InvariantCulture);
}
