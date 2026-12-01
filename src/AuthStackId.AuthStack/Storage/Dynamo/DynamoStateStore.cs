using Amazon.DynamoDBv2.DocumentModel;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>The five kinds of state in one table, each under its own key prefix (<see cref="StateKeys"/>),
/// with the attributes its kind uses. Spent state-token ids share the table under <c>jti:</c>.</summary>
internal class DynamoStateStore(DynamoAuthDb db) : IAuthStackStateStore
{
    private const int TtlMinutes = 10;

    private string TableName => $"{db.TablePrefix}authstack-states";

    public Task SaveCodeVerifierAsync(string stateId, string codeVerifier) =>
        SaveAsync(new StateEntity { StateToken = StateKeys.CodeVerifier + stateId, CodeVerifier = codeVerifier });

    public async Task<string?> TakeCodeVerifierAsync(string stateId) =>
        (await TakeAsync(StateKeys.CodeVerifier + stateId))?.CodeVerifier;

    public Task SaveSamlRequestAsync(string requestId, PendingSamlRequest request) =>
        SaveAsync(new StateEntity
        {
            StateToken = StateKeys.SamlRequest + requestId,
            Provider = request.Provider,
            CsrfHash = request.CsrfHash,
        });

    public async Task<PendingSamlRequest?> TakeSamlRequestAsync(string requestId) =>
        await TakeAsync(StateKeys.SamlRequest + requestId) is { Provider: { } provider, CsrfHash: { } csrfHash }
            ? new PendingSamlRequest(provider, csrfHash)
            : null;

    public Task SaveSignInAsync(string key, CompletedSignIn signIn) =>
        SaveAsync(SignInEntity(StateKeys.SignIn + key, signIn));

    public async Task<CompletedSignIn?> TakeSignInAsync(string key) =>
        ToSignIn(await TakeAsync(StateKeys.SignIn + key));

    public Task SaveExtensionSignInAsync(string key, CompletedSignIn signIn) =>
        SaveAsync(SignInEntity(StateKeys.ExtensionSignIn + key, signIn));

    public async Task<CompletedSignIn?> TakeExtensionSignInAsync(string key) =>
        ToSignIn(await TakeAsync(StateKeys.ExtensionSignIn + key));

    public Task SaveRegistrationAsync(string key, PendingRegistration registration) =>
        SaveAsync(new StateEntity
        {
            StateToken = StateKeys.Registration + key,
            Provider = registration.Provider,
            Email = registration.Identity.Email,
            Name = registration.Identity.Name,
            Subject = registration.Identity.Subject,
            VerifiedBy = EmailVerificationText.ToText(registration.Identity.VerifiedBy),
            IsEmailRevealed = registration.IsEmailRevealed,
        });

    public async Task<PendingRegistration?> GetRegistrationAsync(string key)
    {
        var entity = await db.GetAsync<StateEntity>(StateKeys.Registration + key);
        return entity is null || IsExpired(entity) ? null : ToRegistration(entity);
    }

    public async Task MarkEmailRevealedAsync(string key)
    {
        // UpdateItem rather than read-modify-write to avoid a lost-update race between concurrent
        // /exchange calls for the same registration_required nonce.
        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = TableName,
                Key = new Dictionary<string, AttributeValue>
                {
                    ["stateToken"] = new AttributeValue { S = StateKeys.Registration + key }
                },
                UpdateExpression = "SET isEmailRevealed = :t",
                ConditionExpression = "attribute_exists(stateToken)",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":t"] = new AttributeValue { BOOL = true }
                }
            });
        }
        catch (ConditionalCheckFailedException) { }
    }

    public async Task<PendingRegistration?> TakeRegistrationAsync(string key)
    {
        var entity = await TakeAsync(StateKeys.Registration + key);
        return entity is null ? null : ToRegistration(entity);
    }

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        // Raw PutItem with ConditionExpression is the only truly atomic check-and-set in DynamoDB.
        // DynamoDBContext.SaveAsync has no conditional-write support, so we bypass the ORM here.
        // The "jti:" prefix keeps them apart from the states, whose keys carry their kind's prefix.
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(5); // TTL matches JWT lifetime, not state TTL
        try
        {
            await db.RawClient.PutItemAsync(new PutItemRequest
            {
                TableName = TableName,
                Item = new Dictionary<string, AttributeValue>
                {
                    ["stateToken"] = new AttributeValue { S = $"jti:{jti}" },
                    ["ttl"] = new AttributeValue { N = expiresAt.ToUnixTimeSeconds().ToString() },
                    ["createdAt"] = new AttributeValue { S = DateTimeOffset.UtcNow.ToString("O") }
                },
                ConditionExpression = "attribute_not_exists(stateToken)"
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    private async Task SaveAsync(StateEntity entity)
    {
        // A key already there means a duplicate or a replay.
        if (await db.GetAsync<StateEntity>(entity.StateToken) is not null)
            throw new InvalidOperationException("A state with this key already exists. Possible duplicate or replay attempt.");

        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(TtlMinutes);
        entity.ExpiresAt = expiresAt.ToString("O");
        entity.Ttl = expiresAt.ToUnixTimeSeconds();
        entity.CreatedAt = now.ToString("O");
        await db.SaveAsync(entity);
    }

    private async Task<StateEntity?> TakeAsync(string storedKey)
    {
        // DeleteItem with ReturnValues=ALL_OLD is DynamoDB's atomic fetch-and-delete: the condition
        // makes it fail for every caller but the one that removes the item.
        try
        {
            var response = await db.RawClient.DeleteItemAsync(new DeleteItemRequest
            {
                TableName = TableName,
                Key = new Dictionary<string, AttributeValue>
                {
                    ["stateToken"] = new AttributeValue { S = storedKey }
                },
                ConditionExpression = "attribute_exists(stateToken)",
                ReturnValues = "ALL_OLD",
            });

            var entity = db.Context.FromDocument<StateEntity>(Document.FromAttributeMap(response.Attributes));

            // The item is gone either way, but a state past its expiry is not handed over:
            // DynamoDB deletes it only some time after its TTL, often days.
            return IsExpired(entity) ? null : entity;
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }
    }

    // DynamoDB deletes an item some time after its TTL, often days, so a state can outlive its
    // 10 minutes. The expiry is enforced here, as in the other stores.
    private static bool IsExpired(StateEntity entity) =>
        !DateTimeOffset.TryParse(entity.ExpiresAt, out var expiresAt) || expiresAt <= DateTimeOffset.UtcNow;

    private static StateEntity SignInEntity(string storedKey, CompletedSignIn signIn) => new()
    {
        StateToken = storedKey,
        UserId = signIn.UserId,
        SessionId = signIn.SessionId,
        RedirectUrl = signIn.RedirectUrl,
    };

    private static CompletedSignIn? ToSignIn(StateEntity? entity) =>
        entity is { UserId: { } userId, SessionId: { } sessionId } ? new CompletedSignIn(userId, sessionId, entity.RedirectUrl) : null;

    private static PendingRegistration? ToRegistration(StateEntity entity) =>
        entity is { Provider: { } provider, Email: { } email, Name: { } name, Subject: { } subject }
        && EmailVerificationText.FromText(entity.VerifiedBy) is { } verifiedBy
            ? new PendingRegistration(provider, new AuthStackUserInfo(email, name, verifiedBy, subject), entity.IsEmailRevealed)
            : null;
}
