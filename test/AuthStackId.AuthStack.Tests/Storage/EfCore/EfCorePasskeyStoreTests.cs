using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCorePasskeyStoreTests : PasskeyStoreContract, IDisposable
{
    private readonly SqliteConnection _connection;

    public EfCorePasskeyStoreTests()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        _connection = connection;
        Challenges = new EfCoreChallengeStore(factory);
        Credentials = new EfCoreCredentialStore(factory);
    }

    protected override IAuthStackChallengeStore Challenges { get; }
    protected override IAuthStackCredentialStore Credentials { get; }

    public void Dispose() => _connection.Dispose();
}
