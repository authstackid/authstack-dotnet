using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Stores;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCoreUserStoreSignInTests : UserStoreSignInContract, IDisposable
{
    public sealed class Sqlite() : EfCoreUserStoreSignInTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreUserStoreSignInTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreUserStoreSignInTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;

    private EfCoreUserStoreSignInTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        Users = new EfCoreUserStore(_db.Factory);
    }

    protected override IAuthStackUserStore Users { get; }

    public void Dispose() => _db.Dispose();
}
