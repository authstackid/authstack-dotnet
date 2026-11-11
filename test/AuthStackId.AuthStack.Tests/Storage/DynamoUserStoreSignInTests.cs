using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The sign-in contract against a real DynamoDB Local, with a users table of its own.</summary>
public class DynamoUserStoreSignInTests : UserStoreSignInContract, IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoUserStore? _users;

    protected override IAuthStackUserStore Users => _users!;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateAsync(DynamoTestTable.Users);
        _users = new DynamoUserStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }
}
