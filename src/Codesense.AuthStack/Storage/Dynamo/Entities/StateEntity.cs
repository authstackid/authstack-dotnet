using Amazon.DynamoDBv2.DataModel;

namespace Codesense.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("auth-states")]
internal class StateEntity
{
    [DynamoDBHashKey("stateToken")]
    public string StateToken { get; set; } = string.Empty;

    [DynamoDBProperty("userId")]
    public string? UserId { get; set; }

    [DynamoDBProperty("refreshToken")]
    public string? RefreshToken { get; set; }

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;
}
