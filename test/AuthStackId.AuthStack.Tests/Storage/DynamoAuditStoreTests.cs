using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The audit store against a real DynamoDB Local with an audit table of its own.</summary>
public class DynamoAuditStoreTests : IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoAuditStore? _sut;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateAsync(DynamoTestTable.Audit);
        _sut = new DynamoAuditStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    [SkippableFact]
    public async Task GetForUserAsync_IsEmptyForAUserWithNoEntries()
    {
        await _sut!.RecordAsync(new AuditEntry("user-2", "admin-1", "revoke_session", "abc", "2026-10-01T00:00:00.0000000+00:00"));

        Assert.Empty(await _sut.GetForUserAsync("user-1"));
    }

    [SkippableFact]
    public async Task GetForUserAsync_ListsTheUsersEntriesNewestFirst()
    {
        await _sut!.RecordAsync(new AuditEntry("user-1", "admin-1", "revoke_session", "abc", "2026-10-01T00:00:00.0000000+00:00"));
        await _sut.RecordAsync(new AuditEntry("user-1", "user-1", "sign_out_everywhere", null, "2026-10-02T00:00:00.0000000+00:00"));
        await _sut.RecordAsync(new AuditEntry("user-2", "admin-1", "revoke_session", "def", "2026-10-03T00:00:00.0000000+00:00"));

        var entries = await _sut.GetForUserAsync("user-1");

        Assert.Equal(["sign_out_everywhere", "revoke_session"], entries.Select(entry => entry.Action));
        Assert.Null(entries[0].Detail);
        Assert.Equal("abc", entries[1].Detail);
    }
}
