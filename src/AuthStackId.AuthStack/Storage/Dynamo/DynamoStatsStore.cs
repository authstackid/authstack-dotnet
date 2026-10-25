using System.Globalization;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Statistics;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Table <c>{prefix}authstack-stats</c>, hash-keyed on <c>period</c> — one item per bucket,
/// with a dynamic attribute per counter name. Reads the raw item rather than a fixed entity, since the
/// counter set (SignUps, SignIns, SignIns:{provider}, ActiveUsers) is open-ended.
///
/// The same table also holds one membership item per user and bucket, keyed
/// <c>au#{period}#{userId}</c>: it records that the user was counted into that bucket's ActiveUsers.
/// A bucket item never grows with its user count, so a bucket never hits the 400 KB item limit. The
/// day and week membership items carry a <c>ttl</c>, so they expire with the bucket once TTL is
/// switched on for the table; the month, year and all-time ones have none and stay.</summary>
internal class DynamoStatsStore(DynamoAuthDb db) : IAuthStackStatsStore
{
    private const string MembershipKeyPrefix = "au#";
    private const int MaxTransactionAttempts = 3;

    private string TableName => db.TablePrefix + "authstack-stats";

    public Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default) =>
        // ADD's clause syntax has no "=" between name and value: "ADD #f0 :v0, #f1 :v1".
        ApplyAsync(updates, "ADD", "{0} {1}", ct);

    public Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default) =>
        // SET's clause syntax is an assignment: "SET #f0 = :v0, #f1 = :v1".
        ApplyAsync(values, "SET", "{0} = {1}", ct);

    /// <summary>One transaction per period, run in parallel: put the user's membership item only if it
    /// is absent, and add 1 to the bucket's ActiveUsers counter. Both happen or neither does, so a
    /// failure between them can't leave a user recorded but not counted, or counted twice. A user
    /// already recorded in the bucket fails the put's condition, which cancels the transaction and
    /// changes nothing — the expected outcome of every repeat sign-in, not an error.</summary>
    public Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default) =>
        Task.WhenAll(periods.Select(period => RecordActiveUserInAsync(period, userId, ct)));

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
            .Where(kv => kv.Key != "period" && kv.Value.N is not null)
            .ToDictionary(kv => kv.Key, kv => long.Parse(kv.Value.N));

        return new StatsSnapshot(period, counters);
    }

    private async Task RecordActiveUserInAsync(string period, string userId, CancellationToken ct)
    {
        var membership = new Dictionary<string, AttributeValue>
        {
            ["period"] = new() { S = $"{MembershipKeyPrefix}{period}#{userId}" },
        };
        if (StatsPeriods.MembershipExpiryFor(period) is { } expiry)
            membership["ttl"] = new AttributeValue { N = expiry.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture) };

        var request = new TransactWriteItemsRequest
        {
            TransactItems =
            [
                new TransactWriteItem
                {
                    Put = new Put
                    {
                        TableName = TableName,
                        Item = membership,
                        // "period" is a DynamoDB reserved word, so the condition names it by alias.
                        ConditionExpression = "attribute_not_exists(#period)",
                        ExpressionAttributeNames = new Dictionary<string, string> { ["#period"] = "period" },
                    },
                },
                new TransactWriteItem
                {
                    Update = new Update
                    {
                        TableName = TableName,
                        Key = new Dictionary<string, AttributeValue> { ["period"] = new() { S = period } },
                        UpdateExpression = "ADD ActiveUsers :one",
                        ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":one"] = new() { N = "1" } },
                    },
                },
            ],
        };

        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await db.RawClient.TransactWriteItemsAsync(request, ct);
                return;
            }
            catch (TransactionCanceledException ex) when (IsAlreadyRecorded(ex))
            {
                return;
            }
            catch (TransactionCanceledException ex) when (IsConflict(ex) && attempt < MaxTransactionAttempts)
            {
                // Two first sign-ins in the same bucket overlapped, and DynamoDB runs only one
                // transaction at a time on an item. The jitter keeps the two from colliding again.
                await Task.Delay(Random.Shared.Next(10, 50) * attempt, ct);
            }
        }
    }

    // The transaction's items are reported in request order: the put's condition is the first.
    private static bool IsAlreadyRecorded(TransactionCanceledException ex) =>
        ex.CancellationReasons?.FirstOrDefault()?.Code == "ConditionalCheckFailed";

    private static bool IsConflict(TransactionCanceledException ex) =>
        ex.CancellationReasons?.Any(reason => reason.Code == "TransactionConflict") == true;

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
