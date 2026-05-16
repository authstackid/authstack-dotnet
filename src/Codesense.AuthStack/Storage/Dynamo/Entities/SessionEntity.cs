using Amazon.DynamoDBv2.DataModel;

namespace Codesense.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("authstack-sessions")]
internal class SessionEntity
{
    [DynamoDBHashKey("sessionId")]
    public string SessionId { get; set; } = string.Empty;

    [DynamoDBGlobalSecondaryIndexHashKey("userId-index")]
    [DynamoDBProperty("userId")]
    public string UserId { get; set; } = string.Empty;

    [DynamoDBProperty("provider")]
    public string Provider { get; set; } = string.Empty;

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    // Carried through every rotation — anchor for the absolute session cap.
    [DynamoDBProperty("loginAt")]
    public string LoginAt { get; set; } = string.Empty;

    [DynamoDBProperty("isRotated")]
    public bool IsRotated { get; set; }

    // Unix epoch timestamp read by DynamoDB TTL to auto-delete expired sessions
    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }
}
