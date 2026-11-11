using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>How the user store reads, against a real DynamoDB Local with a users table of its own.</summary>
public class DynamoUserStoreReadTests : IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoUserStore? _sut;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateRecordingAsync(DynamoTestTable.Users);
        _sut = new DynamoUserStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    private static AuthStackUser MakeUser(string id = "user-1", string email = "user-1@example.com") => new()
    {
        UserId = id,
        Email = email,
        Name = "Test User",
        CreatedAt = "2026-10-01T00:00:00.0000000+00:00",
        LastLoginAt = "2026-10-01T00:00:00.0000000+00:00",
    };

    // DynamoDB Local answers every read consistently, so what a test can check is what the store
    // asks for: an eventually consistent read is DynamoDB's default, and real DynamoDB then
    // may miss a row written an instant before.
    [SkippableFact]
    public async Task GetAsync_AsksForAConsistentRead()
    {
        await _sut!.CreateAsync(MakeUser());
        _server!.Reads.Clear();

        var user = await _sut.GetAsync("user-1");

        Assert.NotNull(user);
        var read = Assert.Single(_server.Reads);
        Assert.Equal(_server.TablePrefix + "authstack-users", read.TableName);
        Assert.True(read.ConsistentRead);
    }

    // A global secondary index is always eventually consistent. An item with no value for the index's
    // key is not in it, which is how the index looks when it has not caught up with a new user.
    [SkippableFact]
    public async Task GetByEmailAsync_FindsAUserTheEmailIndexDoesNotListYet()
    {
        await _sut!.CreateAsync(MakeUser());
        await _server!.Client.UpdateItemAsync(new UpdateItemRequest
        {
            TableName = _server.TablePrefix + "authstack-users",
            Key = new Dictionary<string, AttributeValue> { ["userId"] = new() { S = "user-1" } },
            UpdateExpression = "REMOVE email",
        });

        var user = await _sut.GetByEmailAsync("User-1@Example.com");

        Assert.NotNull(user);
        Assert.Equal("user-1", user.UserId);
    }

    [SkippableFact]
    public async Task GetByEmailAsync_ForAnAddressWithNoUserReturnsNull()
    {
        await _sut!.CreateAsync(MakeUser());

        Assert.Null(await _sut.GetByEmailAsync("nobody@example.com"));
    }

    [SkippableFact]
    public async Task GetByEmailAsync_FindsAUserThroughTheIndex()
    {
        await _sut!.CreateAsync(MakeUser());

        var user = await _sut.GetByEmailAsync("USER-1@example.com");

        Assert.Equal("user-1", user?.UserId);
    }
}
