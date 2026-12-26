using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>How the user store finds and fixes rows the admin Users page can't list, against a real
/// DynamoDB Local. A scan whose filter matches nothing returns pages with no items.</summary>
public class DynamoUserStoreReindexTests : IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoUserStore? _sut;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateAsync(DynamoTestTable.Users);
        _sut = new DynamoUserStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    private static AuthStackUser MakeUser() => new()
    {
        UserId = "user-1",
        Email = "user-1@example.com",
        Name = "Test User",
        CreatedAt = "2026-10-01T00:00:00.0000000+00:00",
        LastLoginAt = "2026-10-01T00:00:00.0000000+00:00",
    };

    /// <summary>A user row as written before rows carried their kind.</summary>
    private Task PutRowWithNoKindAsync() =>
        _server!.Client.PutItemAsync(new PutItemRequest
        {
            TableName = _server.TableName(DynamoTestTable.Users),
            Item = new Dictionary<string, AttributeValue>
            {
                ["userId"] = new() { S = "user-old" },
                ["email"] = new() { S = "old@example.com" },
                ["createdAt"] = new() { S = "2026-09-01T00:00:00.0000000+00:00" },
            },
        });

    [SkippableFact]
    public async Task HasUnindexedUsersAsync_IsFalseWhenEveryRowHasItsKind()
    {
        await _sut!.CreateAsync(MakeUser());

        Assert.False(await _sut.HasUnindexedUsersAsync());
    }

    [SkippableFact]
    public async Task HasUnindexedUsersAsync_FindsARowWithNoKind()
    {
        await _sut!.CreateAsync(MakeUser());
        await PutRowWithNoKindAsync();

        Assert.True(await _sut.HasUnindexedUsersAsync());
    }

    [SkippableFact]
    public async Task ReindexMissingAsync_GivesOnlyTheRowsWithNoKindTheirKind()
    {
        await _sut!.CreateAsync(MakeUser());
        await PutRowWithNoKindAsync();

        Assert.Equal(1, await _sut.ReindexMissingAsync());
        Assert.False(await _sut.HasUnindexedUsersAsync());
        Assert.Equal(0, await _sut.ReindexMissingAsync());
    }
}
