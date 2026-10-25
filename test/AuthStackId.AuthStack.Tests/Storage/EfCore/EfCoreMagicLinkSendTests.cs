using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreMagicLinkSendTests : MagicLinkSendContract, IDisposable
{
    private readonly SqliteConnection _connection;

    public EfCoreMagicLinkSendTests()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        _connection = connection;
        Store = new EfCoreMagicLinkStore(factory);
    }

    internal override IAuthStackMagicLinkStore Store { get; }

    public void Dispose() => _connection.Dispose();
}
