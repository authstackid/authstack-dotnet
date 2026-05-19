using Amazon.DynamoDBv2.DataModel;

namespace AuthStackId.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("authstack-magic-tokens")]
internal class MagicLinkTokenEntity
{
    [DynamoDBHashKey("tokenHash")]
    public string TokenHash { get; set; } = string.Empty;

    [DynamoDBProperty("email")]
    public string Email { get; set; } = string.Empty;

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    // Unix epoch seconds read by DynamoDB TTL to auto-delete expired tokens.
    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }
}
