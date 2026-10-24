using Amazon.DynamoDBv2.DataModel;

namespace AuthStackId.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("authstack-passkey-credentials")]
internal class PasskeyCredentialEntity
{
    [DynamoDBHashKey("credentialId")]
    public string CredentialId { get; set; } = string.Empty;

    [DynamoDBGlobalSecondaryIndexHashKey("userId-index")]
    [DynamoDBProperty("userId")]
    public string UserId { get; set; } = string.Empty;

    [DynamoDBProperty("publicKey")]
    public string PublicKey { get; set; } = string.Empty;

    [DynamoDBProperty("aaguid")]
    public string Aaguid { get; set; } = string.Empty;

    [DynamoDBProperty("deviceName")]
    public string DeviceName { get; set; } = string.Empty;

    [DynamoDBProperty("signCount")]
    public long SignCount { get; set; }

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    [DynamoDBProperty("lastUsedAt")]
    public string LastUsedAt { get; set; } = string.Empty;
}
