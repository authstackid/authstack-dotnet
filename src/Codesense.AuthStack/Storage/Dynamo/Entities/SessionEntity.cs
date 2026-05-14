using Amazon.DynamoDBv2.DataModel;

namespace Codesense.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("sessions")]
internal class SessionEntity
{
    [DynamoDBHashKey("sessionId")]
    public string SessionId { get; set; } = string.Empty;

    [DynamoDBProperty("refreshToken")]
    public string RefreshToken { get; set; } = string.Empty;

    [DynamoDBGlobalSecondaryIndexHashKey("userId-index")]
    [DynamoDBProperty("userId")]
    public string UserId { get; set; } = string.Empty;

    [DynamoDBProperty("provider")]
    public string Provider { get; set; } = string.Empty;

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    [DynamoDBProperty("isRotated")]
    public bool IsRotated { get; set; }
}
