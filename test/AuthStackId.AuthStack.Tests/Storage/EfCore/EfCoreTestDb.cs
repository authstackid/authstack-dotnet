using AuthStackId.AuthStack.Storage.EfCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

// SQLite :memory: databases are scoped to a single connection. IDbContextFactory opens a new
// connection per context, so a plain "DataSource=:memory:" string gives each context a fresh
// empty database — store operations won't persist data between calls. The factory must share
// a single open connection for the lifetime of the test.
internal static class EfCoreTestDb
{
    public static (IDbContextFactory<AuthStackDbContext> Factory, SqliteConnection Connection)
        CreateFactory(Action<EfCoreOptions>? configureOptions = null)
    {
        var connection = new SqliteConnection("DataSource=:memory:");
        connection.Open(); // keep alive — each DbContext reuses this connection

        var factory = Build(o => o.UseSqlite(connection), configureOptions);
        return (factory, connection); // caller disposes connection after test
    }

    /// <summary>A factory whose contexts each open a connection of their own to a database file, as a
    /// real store's do. For a test where requests really run at once: the one connection
    /// <see cref="CreateFactory"/> shares is not safe to use from two threads, and under that load it
    /// corrupts (a request answered wrongly, or a <c>NullReferenceException</c> inside
    /// <c>SqliteConnection.Close</c>). SQLite makes a second writer wait its turn.</summary>
    /// <returns>The factory, and what removes the database file once the test is done.</returns>
    public static (IDbContextFactory<AuthStackDbContext> Factory, Action Cleanup) CreateFileBackedFactory()
    {
        var path = Path.Combine(Path.GetTempPath(), $"authstack-test-{Guid.NewGuid():N}.db");
        var connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString();

        var factory = Build(o => o.UseSqlite(connectionString), configureOptions: null);
        using (var ctx = factory.CreateDbContext())
        {
            // Readers do not block the writer, so a request's read never waits on another's write.
            ctx.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");
        }

        return (factory, () =>
        {
            foreach (var file in new[] { path, path + "-wal", path + "-shm" })
                File.Delete(file);
        });
    }

    private static IDbContextFactory<AuthStackDbContext> Build(
        Action<DbContextOptionsBuilder> useSqlite, Action<EfCoreOptions>? configureOptions)
    {
        var services = new ServiceCollection();

        var opts = new EfCoreOptions();
        configureOptions?.Invoke(opts);
        services.Configure<EfCoreOptions>(o =>
        {
            o.TablePrefix = opts.TablePrefix;
            o.RotationTombstoneTtl = opts.RotationTombstoneTtl;
        });

        services.AddDbContextFactory<AuthStackDbContext>(useSqlite);
        var provider = services.BuildServiceProvider();

        var factory = provider.GetRequiredService<IDbContextFactory<AuthStackDbContext>>();
        using var ctx = factory.CreateDbContext();
        ctx.Database.EnsureCreated();
        return factory;
    }
}
