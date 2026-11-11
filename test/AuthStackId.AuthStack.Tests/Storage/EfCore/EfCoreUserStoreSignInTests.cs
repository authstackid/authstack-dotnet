using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreUserStoreSignInTests : UserStoreSignInContract, IDisposable
{
    private readonly SqliteConnection _connection;

    public EfCoreUserStoreSignInTests()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        _connection = connection;
        Users = new EfCoreUserStore(factory);
    }

    protected override IAuthStackUserStore Users { get; }

    public void Dispose() => _connection.Dispose();
}
