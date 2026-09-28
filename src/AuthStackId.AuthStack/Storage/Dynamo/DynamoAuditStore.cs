using Amazon.DynamoDBv2.Model;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Table {prefix}authstack-audit — hash key userId, range key auditId. auditId is
/// "{CreatedAt}#{Guid}", the same ISO-timestamp-prefixed-uniqueness-suffix shape used for event ids
/// elsewhere in this codebase's ecosystem: it sorts chronologically as a plain string, so a
/// ScanIndexForward=false Query is newest-first with no extra sort field.</summary>
internal class DynamoAuditStore(DynamoAuthDb db) : IAuthStackAuditStore
{
    private string TableName => db.TablePrefix + "authstack-audit";

    public Task RecordAsync(AuditEntry entry, CancellationToken ct = default)
    {
        var auditId = $"{entry.CreatedAt}#{Guid.NewGuid():N}";
        var item = new Dictionary<string, AttributeValue>
        {
            ["userId"] = new AttributeValue { S = entry.UserId },
            ["auditId"] = new AttributeValue { S = auditId },
            ["actorId"] = new AttributeValue { S = entry.ActorId },
            ["action"] = new AttributeValue { S = entry.Action },
            ["createdAt"] = new AttributeValue { S = entry.CreatedAt },
        };
        if (entry.Detail is not null)
            item["detail"] = new AttributeValue { S = entry.Detail };

        return db.RawClient.PutItemAsync(new PutItemRequest { TableName = TableName, Item = item }, ct);
    }

    public async Task<IReadOnlyList<AuditEntry>> GetForUserAsync(string userId, int limit = 50, CancellationToken ct = default)
    {
        var response = await db.RawClient.QueryAsync(new QueryRequest
        {
            TableName = TableName,
            KeyConditionExpression = "userId = :userId",
            ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":userId"] = new() { S = userId } },
            ScanIndexForward = false,
            Limit = limit,
        }, ct);

        return response.Items
            .Select(item => new AuditEntry(
                UserId: item["userId"].S,
                ActorId: item["actorId"].S,
                Action: item["action"].S,
                Detail: item.TryGetValue("detail", out var detail) ? detail.S : null,
                CreatedAt: item["createdAt"].S))
            .ToList();
    }
}
