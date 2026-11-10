using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The state store against a real DynamoDB Local. Real DynamoDB deletes an expired item
/// only some time after its TTL, often days, and DynamoDB Local never does, so a row past its
/// expiry is still there to be read: the store must refuse it on its own.</summary>
public class DynamoStateStoreTests : IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoStateStore? _sut;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateAsync(DynamoTestTable.States);
        _sut = new DynamoStateStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    /// <summary>Moves the state's expiry into the past, as the passing of its 10 minutes would.</summary>
    private async Task ExpireAsync(string stateToken)
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-1);
        await _server!.Client.UpdateItemAsync(new UpdateItemRequest
        {
            TableName = _server.TableName(DynamoTestTable.States),
            Key = new Dictionary<string, AttributeValue> { ["stateToken"] = new() { S = stateToken } },
            UpdateExpression = "SET expiresAt = :past, #ttl = :ttl",
            ExpressionAttributeNames = new Dictionary<string, string> { ["#ttl"] = "ttl" },
            ExpressionAttributeValues = new Dictionary<string, AttributeValue>
            {
                [":past"] = new() { S = past.ToString("O") },
                [":ttl"] = new() { N = past.ToUnixTimeSeconds().ToString() },
            },
        });
    }

    [SkippableFact]
    public async Task GetAsync_ReturnsAStateBeforeItsExpiry()
    {
        await _sut!.CreateAsync("nonce-1", codeVerifier: "verifier-1");

        var state = await _sut.GetAsync("nonce-1");

        Assert.NotNull(state);
        Assert.Equal("nonce-1", state.StateToken);
        Assert.Equal("verifier-1", state.CodeVerifier);
    }

    [SkippableFact]
    public async Task GetAsync_RefusesAStatePastItsExpiry()
    {
        await _sut!.CreateAsync("nonce-1");
        await ExpireAsync("nonce-1");

        Assert.Null(await _sut.GetAsync("nonce-1"));
    }

    [SkippableFact]
    public async Task GetAsync_RefusesAPendingRegistrationPastItsExpiry()
    {
        await _sut!.CreateAsync("nonce-1");
        await _sut.PendAsync("nonce-1", "google", new AuthStackUserInfo("a@example.com", "Ada", EmailVerification.VerifiedClaim, "subject-1"));
        await ExpireAsync("nonce-1");

        Assert.Null(await _sut.GetAsync("nonce-1"));
    }

    [SkippableFact]
    public async Task GetAsync_RefusesACompletedStatePastItsExpiry()
    {
        await _sut!.CreateAsync("nonce-1");
        await _sut.CompleteAsync("nonce-1", "user-1", "session-1");
        await ExpireAsync("nonce-1");

        Assert.Null(await _sut.GetAsync("nonce-1"));
    }
}
