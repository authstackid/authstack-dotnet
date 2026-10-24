using Amazon.DynamoDBv2.DataModel;

namespace AuthStackId.AuthStack.Storage.Dynamo.Entities;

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

    // The passkey that signed the session in; absent for every other sign-in method. Carried through
    // rotation, and kept on the tombstone, so removing the passkey finds every session it made.
    [DynamoDBProperty("credentialId")]
    public string? CredentialId { get; set; }

    // Nullable so unrotated sessions have no isRotated attribute in DynamoDB.
    // MarkRotatedAsync uses attribute_not_exists(isRotated) to avoid any type dependency.
    [DynamoDBProperty("isRotated")]
    public bool? IsRotated { get; set; }

    // Set together with isRotated in the same conditional write — a tombstone never exists
    // without already recording which session replaced it.
    [DynamoDBProperty("successorSessionId")]
    public string? SuccessorSessionId { get; set; }

    [DynamoDBProperty("rotatedAt")]
    public string? RotatedAt { get; set; }

    // Unix epoch timestamp read by DynamoDB TTL to auto-delete expired sessions
    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }
}
