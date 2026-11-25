using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

/// <summary>An empty AuthStack schema for one test, made with <c>EnsureCreated</c>. On PostgreSQL and
/// SQL Server it is a database of its own on the real server of <see cref="StoreServers"/>, so tests
/// running at once never see each other's rows, and a test whose server is not configured skips.
/// Disposing removes the database.</summary>
internal sealed class EfCoreTestDb : IDisposable
{
    private readonly Action _remove;

    private EfCoreTestDb(IDbContextFactory<AuthStackDbContext> factory, Action remove)
    {
        Factory = factory;
        _remove = remove;
    }

    public IDbContextFactory<AuthStackDbContext> Factory { get; }

    /// <summary>A schema for a test whose calls run one after another. On SQLite it is an in-memory
    /// database, which lives as long as its connection, so every context shares one open
    /// connection.</summary>
    public static EfCoreTestDb Create(EfCoreDatabase database) =>
        database == EfCoreDatabase.Sqlite ? CreateSqliteInMemory() : CreateOnServer(database);

    /// <summary>A schema for a test whose calls really run at once, where every context opens a
    /// connection of its own, as a real store's do. On SQLite it is a database file: the one
    /// connection <see cref="Create"/> shares is not safe to use from two threads, and under that load
    /// it corrupts (a request answered wrongly, or a <c>NullReferenceException</c> inside
    /// <c>SqliteConnection.Close</c>). SQLite makes a second writer wait its turn.</summary>
    public static EfCoreTestDb CreateForConcurrency(EfCoreDatabase database) =>
        database == EfCoreDatabase.Sqlite ? CreateSqliteFile() : CreateOnServer(database);

    public void Dispose() => _remove();

    private static EfCoreTestDb CreateSqliteInMemory()
    {
        var connection = new SqliteConnection("DataSource=:memory:");
        connection.Open();
        return new EfCoreTestDb(Build(o => o.UseSqlite(connection)), connection.Dispose);
    }

    private static EfCoreTestDb CreateSqliteFile()
    {
        var path = Path.Combine(Path.GetTempPath(), $"authstack-test-{Guid.NewGuid():N}.db");
        var connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString();

        var factory = Build(o => o.UseSqlite(connectionString));
        using (var context = factory.CreateDbContext())
        {
            // Readers do not block the writer, so a request's read never waits on another's write.
            context.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");
        }

        return new EfCoreTestDb(factory, () =>
        {
            foreach (var file in new[] { path, path + "-wal", path + "-shm" })
                File.Delete(file);
        });
    }

    private static EfCoreTestDb CreateOnServer(EfCoreDatabase database)
    {
        var name = $"authstack_test_{Guid.NewGuid():N}";
        Action<DbContextOptionsBuilder> useServer = database switch
        {
            EfCoreDatabase.PostgreSql => o => o.UseNpgsql(
                new NpgsqlConnectionStringBuilder(StoreServers.PostgreSql) { Database = name }.ConnectionString),
            EfCoreDatabase.SqlServer => o => o.UseSqlServer(
                new SqlConnectionStringBuilder(StoreServers.SqlServer) { InitialCatalog = name }.ConnectionString),
            _ => throw new ArgumentOutOfRangeException(nameof(database), database, "Not a database server."),
        };

        var factory = NewFactory(useServer);
        using (var context = factory.CreateDbContext())
        {
            try
            {
                // This also makes the database the connection string names.
                context.Database.EnsureCreated();
            }
            catch
            {
                // The database can be made before its tables fail, and no Dispose would remove it.
                context.Database.EnsureDeleted();
                throw;
            }
        }

        return new EfCoreTestDb(factory, () =>
        {
            using var context = factory.CreateDbContext();
            context.Database.EnsureDeleted();
        });
    }

    private static IDbContextFactory<AuthStackDbContext> Build(Action<DbContextOptionsBuilder> useDatabase)
    {
        var factory = NewFactory(useDatabase);
        using var context = factory.CreateDbContext();
        context.Database.EnsureCreated();
        return factory;
    }

    private static IDbContextFactory<AuthStackDbContext> NewFactory(Action<DbContextOptionsBuilder> useDatabase)
    {
        var services = new ServiceCollection();
        services.AddOptions<EfCoreOptions>();
        services.AddDbContextFactory<AuthStackDbContext>(useDatabase);
        return services.BuildServiceProvider().GetRequiredService<IDbContextFactory<AuthStackDbContext>>();
    }
}
