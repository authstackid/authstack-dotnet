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

        var services = new ServiceCollection();

        var opts = new EfCoreOptions();
        configureOptions?.Invoke(opts);
        services.Configure<EfCoreOptions>(o =>
        {
            o.TablePrefix = opts.TablePrefix;
            o.RotationTombstoneTtl = opts.RotationTombstoneTtl;
        });

        services.AddDbContextFactory<AuthStackDbContext>(o => o.UseSqlite(connection));
        var provider = services.BuildServiceProvider();

        var factory = provider.GetRequiredService<IDbContextFactory<AuthStackDbContext>>();
        using var ctx = factory.CreateDbContext();
        ctx.Database.EnsureCreated();

        return (factory, connection); // caller disposes connection after test
    }
}
