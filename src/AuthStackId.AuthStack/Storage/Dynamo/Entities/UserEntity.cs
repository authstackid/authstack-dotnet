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

    // Range key of created-index: read backwards (newest first) for the admin Users page.
    // Written in one UTC "O" format everywhere CreatedAt is set, so text order is time order.
    [DynamoDBGlobalSecondaryIndexRangeKey("created-index")]
    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    [DynamoDBProperty("lastLoginAt")]
    public string LastLoginAt { get; set; } = string.Empty;

    [DynamoDBProperty("lockedAt")]
    public string? LockedAt { get; set; }

    [DynamoDBProperty("lockedBy")]
    public string? LockedBy { get; set; }

    [DynamoDBProperty("lockReason")]
    public string? LockReason { get; set; }

    /// <summary>Hash key of created-index: a constant so every user sits in the one partition a
    /// query can read backwards by CreatedAt. Users saved before this field existed have no "kind"
    /// attribute and so are absent from the index until a save of the user (a lock or an unlock) or
    /// the admin dashboard's one-time setup job (<c>ReindexMissingAsync</c>) writes it. Recording a
    /// sign-in does not.</summary>
    [DynamoDBGlobalSecondaryIndexHashKey("created-index")]
    [DynamoDBProperty("kind")]
    public string Kind { get; set; } = "user";

    /// <summary>JSON map of provider name to the provider identity that last proved this address.
    /// Null when the user has never signed in through a provider — a magic-link-only user, or any
    /// user whose last sign-in predates this field.</summary>
    [DynamoDBProperty("identities")]
    public string? Identities { get; set; }
}
