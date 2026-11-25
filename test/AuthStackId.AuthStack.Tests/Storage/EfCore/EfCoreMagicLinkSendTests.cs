using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Stores;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCoreMagicLinkSendTests : MagicLinkSendContract, IDisposable
{
    public sealed class Sqlite() : EfCoreMagicLinkSendTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreMagicLinkSendTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreMagicLinkSendTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;

    private EfCoreMagicLinkSendTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        Store = new EfCoreMagicLinkStore(_db.Factory);
    }

    internal override IAuthStackMagicLinkStore Store { get; }

    public void Dispose() => _db.Dispose();
}
