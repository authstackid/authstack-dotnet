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
}
