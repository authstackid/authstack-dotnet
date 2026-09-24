using Amazon.DynamoDBv2.DataModel;

namespace AuthStackId.AuthStack.Storage.Dynamo.Entities;

[DynamoDBTable("authstack-states")]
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

    [DynamoDBProperty("name")]
    public string? Name { get; set; }

    [DynamoDBProperty("provider")]
    public string? Provider { get; set; }

    [DynamoDBProperty("subject")]
    public string? Subject { get; set; }

    /// <summary>The <c>EmailVerification</c> name. Stored as its name rather than its ordinal so
    /// reordering the enum cannot change the meaning of a row already written.</summary>
    [DynamoDBProperty("verifiedBy")]
    public string? VerifiedBy { get; set; }

    [DynamoDBProperty("redirectUrl")]
    public string? RedirectUrl { get; set; }

    /// <summary>The reported error code when the sign-in this state was waiting for failed.</summary>
    [DynamoDBProperty("error")]
    public string? Error { get; set; }

    [DynamoDBProperty("isEmailRevealed")]
    public bool IsEmailRevealed { get; set; }

    [DynamoDBProperty("codeVerifier")]
    public string? CodeVerifier { get; set; }

    [DynamoDBProperty("expiresAt")]
    public string ExpiresAt { get; set; } = string.Empty;

    [DynamoDBProperty("ttl")]
    public long Ttl { get; set; }

    [DynamoDBProperty("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;
}
