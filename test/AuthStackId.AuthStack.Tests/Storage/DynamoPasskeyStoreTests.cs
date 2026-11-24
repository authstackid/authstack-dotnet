using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The passkey store contract against a real DynamoDB Local, with tables of its own.</summary>
public class DynamoPasskeyStoreTests : PasskeyStoreContract, IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoChallengeStore? _challenges;
    private DynamoCredentialStore? _credentials;

    protected override IAuthStackChallengeStore Challenges => _challenges!;
    protected override IAuthStackCredentialStore Credentials => _credentials!;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateAsync(DynamoTestTable.PasskeyChallenges, DynamoTestTable.PasskeyCredentials);
        _challenges = new DynamoChallengeStore(_server.Db);
        _credentials = new DynamoCredentialStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }
}
