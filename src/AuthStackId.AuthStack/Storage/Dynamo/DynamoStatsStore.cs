using Amazon.DynamoDBv2.Model;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Table <c>{prefix}authstack-stats</c>, hash-keyed on <c>period</c> — one item per bucket,
/// with a dynamic attribute per counter name. Reads the raw item rather than a fixed entity, since the
/// counter set (SignUps, SignIns, SignIns:{provider}, ActiveUsers) is open-ended.</summary>
internal class DynamoStatsStore(DynamoAuthDb db) : IAuthStackStatsStore
{
    private string TableName => db.TablePrefix + "authstack-stats";

    public Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default) =>
        // ADD's clause syntax has no "=" between name and value: "ADD #f0 :v0, #f1 :v1".
        ApplyAsync(updates, "ADD", "{0} {1}", ct);

    public Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default) =>
        // SET's clause syntax is an assignment: "SET #f0 = :v0, #f1 = :v1".
        ApplyAsync(values, "SET", "{0} = {1}", ct);

    /// <summary>ADD onto a String Set attribute — DynamoDB's native union, so re-adding a userId
    /// already in the set is a no-op with no read-before-write needed. One UpdateItemRequest per
    /// period, run in parallel, the same shape ApplyAsync uses for the plain counters.</summary>
    public Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default) =>
        Task.WhenAll(periods.Select(period => db.RawClient.UpdateItemAsync(new UpdateItemRequest
        {
            TableName = TableName,
            Key = new Dictionary<string, AttributeValue> { ["period"] = new() { S = period } },
            UpdateExpression = "ADD ActiveUserIds :userId",
            ExpressionAttributeValues = new Dictionary<string, AttributeValue>
            {
                [":userId"] = new AttributeValue { SS = [userId] },
            },
        }, ct)));

    public async Task<StatsSnapshot> GetAsync(string period, CancellationToken ct = default)
    {
        var response = await db.RawClient.GetItemAsync(new GetItemRequest
        {
            TableName = TableName,
            Key = new Dictionary<string, AttributeValue> { ["period"] = new() { S = period } },
        }, ct);

        if (!response.IsItemSet)
            return new StatsSnapshot(period, new Dictionary<string, long>());

        var counters = response.Item
            .Where(kv => kv.Key != "period" && kv.Key != "ActiveUserIds" && kv.Value.N is not null)
            .ToDictionary(kv => kv.Key, kv => long.Parse(kv.Value.N));

        // ActiveUsers is never itself a stored number — it is the size of the ActiveUserIds set
        // RecordActiveUserAsync builds. DynamoDB never stores an empty set, so its absence here
        // means zero, same as any other counter that was never written.
        if (response.Item.TryGetValue("ActiveUserIds", out var activeUserIds) && activeUserIds.SS is { Count: > 0 })
            counters["ActiveUsers"] = activeUserIds.SS.Count;

        return new StatsSnapshot(period, counters);
    }

    /// <summary>One UpdateItemRequest per period bucket — every counter destined for that bucket
    /// combines into a single ADD or SET expression — run in parallel across buckets.</summary>
    private async Task ApplyAsync(
        IReadOnlyList<StatsCounterUpdate> updates, string verb, string partFormat, CancellationToken ct)
    {
        var byPeriod = updates.GroupBy(u => u.Period);

        await Task.WhenAll(byPeriod.Select(group =>
        {
            var names = new Dictionary<string, string>();
            var values = new Dictionary<string, AttributeValue>();
            var parts = new List<string>();

            var i = 0;
            foreach (var update in group)
            {
                var nameAlias = $"#f{i}";
                var valueAlias = $":v{i}";
                parts.Add(string.Format(partFormat, nameAlias, valueAlias));
                names[nameAlias] = update.Counter;
                values[valueAlias] = new AttributeValue { N = update.Amount.ToString() };
                i++;
            }

            return db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = TableName,
                Key = new Dictionary<string, AttributeValue> { ["period"] = new() { S = group.Key } },
                UpdateExpression = $"{verb} {string.Join(", ", parts)}",
                ExpressionAttributeNames = names,
                ExpressionAttributeValues = values,
            }, ct);
        }));
    }
}
