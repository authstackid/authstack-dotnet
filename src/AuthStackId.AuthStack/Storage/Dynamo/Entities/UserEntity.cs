using Amazon.DynamoDBv2.DataModel;

namespace AuthStackId.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("authstack-users")]
internal class UserEntity
{
    [DynamoDBHashKey("userId")]
    public string UserId { get; set; } = string.Empty;

    [DynamoDBProperty("email")]
    public string Email { get; set; } = string.Empty;

    [DynamoDBProperty("name")]
    public string Name { get; set; } = string.Empty;

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    [DynamoDBProperty("lastLoginAt")]
    public string LastLoginAt { get; set; } = string.Empty;

    /// <summary>JSON map of provider name to the provider identity that last proved this address.
    /// Null when the user has never signed in through a provider — a magic-link-only user, or any
    /// user whose last sign-in predates this field.</summary>
    [DynamoDBProperty("identities")]
    public string? Identities { get; set; }
}
