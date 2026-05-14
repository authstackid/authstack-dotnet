using Amazon.DynamoDBv2.DataModel;

namespace Codesense.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("users")]
internal class IdentityEntity
{
    [DynamoDBHashKey("userId")]
    public string UserId { get; set; } = string.Empty;

    [DynamoDBProperty("email")]
    public string Email { get; set; } = string.Empty;

    [DynamoDBProperty("displayName")]
    public string DisplayName { get; set; } = string.Empty;

    [DynamoDBProperty("providers")]
    public List<string> Providers { get; set; } = [];

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    [DynamoDBProperty("lastLoginAt")]
    public string LastLoginAt { get; set; } = string.Empty;
}
