using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Stores;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCorePasskeyStoreTests : PasskeyStoreContract, IDisposable
{
    public sealed class Sqlite() : EfCorePasskeyStoreTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCorePasskeyStoreTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCorePasskeyStoreTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;

    private EfCorePasskeyStoreTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        Challenges = new EfCoreChallengeStore(_db.Factory);
        Credentials = new EfCoreCredentialStore(_db.Factory);
    }

    protected override IAuthStackChallengeStore Challenges { get; }
    protected override IAuthStackCredentialStore Credentials { get; }

    public void Dispose() => _db.Dispose();
}
