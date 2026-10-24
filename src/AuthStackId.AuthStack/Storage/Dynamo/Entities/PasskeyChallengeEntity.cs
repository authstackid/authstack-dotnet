using Amazon.DynamoDBv2.DataModel;

namespace AuthStackId.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("authstack-passkey-challenges")]
internal class PasskeyChallengeEntity
{
    [DynamoDBHashKey("challengeId")]
    public string ChallengeId { get; set; } = string.Empty;

    [DynamoDBProperty("challenge")]
    public string Challenge { get; set; } = string.Empty;

    [DynamoDBProperty("userId")]
    public string? UserId { get; set; }

    [DynamoDBProperty("email")]
    public string? Email { get; set; }

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    // Unix epoch seconds read by DynamoDB TTL to auto-delete expired challenges.
    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }
}
