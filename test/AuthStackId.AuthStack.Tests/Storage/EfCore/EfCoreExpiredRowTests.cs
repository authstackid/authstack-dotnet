using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

/// <summary>The statements the docs' EF Core page gives a scheduled job for deleting expired rows, one
/// for each database, run on that database: they take the expired rows and leave the others.</summary>
public abstract class EfCoreExpiredRowTests : IDisposable
{
    public sealed class Sqlite() : EfCoreExpiredRowTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreExpiredRowTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreExpiredRowTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreDatabase _database;
    private readonly EfCoreTestDb _db;

    private EfCoreExpiredRowTests(EfCoreDatabase database)
    {
        _database = database;
        _db = EfCoreTestDb.Create(database);
    }

    public void Dispose() => _db.Dispose();

    [SkippableFact]
    public async Task The_documented_cleanup_deletes_the_expired_sessions_and_keeps_the_rest()
    {
        var loginAt = DateTimeOffset.UtcNow.ToString("O");
        // An idle time of -1 minute makes a session that expired a minute ago.
        await SessionStore(idleMinutes: -1).CreateAsync("user-1", "session-expired", "google", loginAt);
        await SessionStore(idleMinutes: 60).CreateAsync("user-1", "session-live", "google", loginAt);

        await using var context = _db.Factory.CreateDbContext();
        await context.Database.ExecuteSqlRawAsync(DeleteExpiredSessions(_database));

        Assert.Equal(["session-live"], await context.Sessions.Select(s => s.SessionId).ToListAsync());
    }

    private static string DeleteExpiredSessions(EfCoreDatabase database) => database switch
    {
        EfCoreDatabase.PostgreSql =>
            """DELETE FROM authstack_sessions WHERE "ExpiresAt" < extract(epoch FROM now());""",
        EfCoreDatabase.SqlServer =>
            "DELETE FROM authstack_sessions WHERE ExpiresAt < DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME());",
        EfCoreDatabase.Sqlite =>
            "DELETE FROM authstack_sessions WHERE ExpiresAt < CAST(strftime('%s', 'now') AS INTEGER);",
        _ => throw new ArgumentOutOfRangeException(nameof(database), database, "Not a supported database."),
    };

    private EfCoreSessionStore SessionStore(int idleMinutes) => new(
        _db.Factory,
        Options.Create(new AuthStackOptions { SessionIdleMinutes = idleMinutes }),
        Options.Create(new EfCoreOptions()));
}
