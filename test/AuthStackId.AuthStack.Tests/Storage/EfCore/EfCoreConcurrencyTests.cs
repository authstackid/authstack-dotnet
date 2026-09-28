using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

// These tests use SQLite which serializes concurrent writes through a shared connection.
// They validate correctness logic (CAS, unique constraint) but not true concurrent row-level
// isolation. Run against PostgreSQL or SQL Server to validate production concurrency behaviour.
public class EfCoreConcurrencyTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<AuthStackDbContext> _factory;

    public EfCoreConcurrencyTests()
    {
        (_factory, _connection) = EfCoreTestDb.CreateFactory();
    }

    public void Dispose() => _connection.Dispose();

    private static string LoginAt() => DateTimeOffset.UtcNow.ToString("O");

    private EfCoreSessionStore SessionStore() => new(
        _factory,
        Options.Create(new AuthStackOptions { SessionIdleMinutes = 43200 }),
        Options.Create(new EfCoreOptions()));

    private EfCoreUserStore UserStore() => new(_factory);

    private EfCoreStateStore StateStore() => new(_factory);

    private EfCoreMagicLinkStore MagicLinkStore() => new(_factory);

    [Fact]
    public async Task MarkRotatedAsync_ConcurrentCallers_OnlyOneWins()
    {
        var store = SessionStore();
        await store.CreateAsync("user-1", "session-concurrent", "google", LoginAt());

        var results = await Task.WhenAll(
            Enumerable.Range(0, 5).Select(i => store.MarkRotatedAsync("session-concurrent", $"session-successor-{i}")));

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(4, results.Count(r => !r));
    }

    [Fact]
    public async Task CreateAsync_ConcurrentDuplicateEmail_OnlyOneSucceeds()
    {
        var store = UserStore();
        var results = await Task.WhenAll(
            Enumerable.Range(0, 5).Select(i => Task.Run(async () =>
            {
                try
                {
                    await store.CreateAsync(new AuthStackUser
                    {
                        UserId = $"user-{i}",
                        Email = "concurrent@example.com",
                        Name = "Test",
                        CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
                        LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
                    });
                    return true;
                }
                catch (InvalidOperationException) { return false; }
            })));

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(4, results.Count(r => !r));
    }

    [Fact]
    public async Task TryMarkStateJtiConsumedAsync_ConcurrentCallers_OnlyOneReturnsTrue()
    {
        var store = StateStore();
        var results = await Task.WhenAll(
            Enumerable.Range(0, 5).Select(_ => store.TryMarkStateJtiConsumedAsync("jti-concurrent")));

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(4, results.Count(r => !r));
    }

    [Fact]
    public async Task ConsumeAsync_ConcurrentCallers_OnlyOneReceivesToken()
    {
        var store = MagicLinkStore();
        await store.StoreAsync(new MagicLinkToken
        {
            TokenHash = "hash-concurrent",
            Email = "user@example.com",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10).ToString("O"),
            Ttl = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds()
        });

        var results = await Task.WhenAll(
            Enumerable.Range(0, 5).Select(_ => store.ConsumeAsync("hash-concurrent")));

        Assert.Equal(1, results.Count(r => r is not null));
        Assert.Equal(4, results.Count(r => r is null));
    }
}
