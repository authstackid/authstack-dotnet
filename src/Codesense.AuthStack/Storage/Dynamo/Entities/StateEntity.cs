using Amazon.DynamoDBv2.DataModel;

namespace Codesense.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("auth-states")]
internal class StateEntity
{
    [DynamoDBHashKey("stateToken")]
    public string StateToken { get; set; } = string.Empty;

    [DynamoDBProperty("userId")]
    public string? UserId { get; set; }

    [DynamoDBProperty("sessionId")]
    public string? SessionId { get; set; }

    [DynamoDBProperty("email")]
    public string? Email { get; set; }

    [DynamoDBProperty("displayName")]
    public string? DisplayName { get; set; }

    [DynamoDBProperty("provider")]
    public string? Provider { get; set; }

    [DynamoDBProperty("redirectUrl")]
    public string? RedirectUrl { get; set; }

    [DynamoDBProperty("isEmailRevealed")]
    public bool IsEmailRevealed { get; set; }

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;
}
