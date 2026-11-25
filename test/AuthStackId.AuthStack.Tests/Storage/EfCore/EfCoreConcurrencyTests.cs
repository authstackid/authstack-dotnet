using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

/// <summary>Callers racing for one row. On SQLite they share one connection, which serializes their
/// writes, so there these check the logic (the compare-and-swap, the unique constraint) and not row-level
/// isolation. On PostgreSQL and SQL Server every caller has a connection of its own, as in production.</summary>
public abstract class EfCoreConcurrencyTests : IDisposable
{
    public sealed class Sqlite() : EfCoreConcurrencyTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreConcurrencyTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreConcurrencyTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;
    private readonly IDbContextFactory<AuthStackDbContext> _factory;

    private EfCoreConcurrencyTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        _factory = _db.Factory;
    }

    public void Dispose() => _db.Dispose();

    private static string LoginAt() => DateTimeOffset.UtcNow.ToString("O");

    private EfCoreSessionStore SessionStore() => new(
        _factory,
        Options.Create(new AuthStackOptions { SessionIdleMinutes = 43200 }),
        Options.Create(new EfCoreOptions()));

    private EfCoreUserStore UserStore() => new(_factory);

    private EfCoreStateStore StateStore() => new(_factory);

    private EfCoreMagicLinkStore MagicLinkStore() => new(_factory);

    [SkippableFact]
    public async Task MarkRotatedAsync_ConcurrentCallers_OnlyOneWins()
    {
        var store = SessionStore();
        await store.CreateAsync("user-1", "session-concurrent", "google", LoginAt());

        var results = await Task.WhenAll(
            Enumerable.Range(0, 5).Select(i => store.MarkRotatedAsync("session-concurrent", $"session-successor-{i}")));

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(4, results.Count(r => !r));
    }

    [SkippableFact]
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

    [SkippableFact]
    public async Task TryMarkStateJtiConsumedAsync_ConcurrentCallers_OnlyOneReturnsTrue()
    {
        var store = StateStore();
        var results = await Task.WhenAll(
            Enumerable.Range(0, 5).Select(_ => store.TryMarkStateJtiConsumedAsync("jti-concurrent")));

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(4, results.Count(r => !r));
    }

    [SkippableFact]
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

/// <summary>The single-use operations again, with a connection of their own for every caller, as a real
/// store's contexts have, so the callers really run at once.</summary>
public abstract class EfCoreSingleUseTests : IDisposable
{
    public sealed class Sqlite() : EfCoreSingleUseTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreSingleUseTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreSingleUseTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;
    private readonly IDbContextFactory<AuthStackDbContext> _factory;

    private EfCoreSingleUseTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.CreateForConcurrency(database);
        _factory = _db.Factory;
    }

    public void Dispose() => _db.Dispose();

    private static async Task<int> CountWinnersAsync(int callers, Func<Task<bool>> attempt) =>
        (await Task.WhenAll(Enumerable.Range(0, callers).Select(_ => Task.Run(attempt)))).Count(won => won);

    [SkippableFact]
    public async Task A_magic_link_token_is_given_to_one_of_many_callers_at_once()
    {
        var store = new EfCoreMagicLinkStore(_factory);
        var expires = DateTimeOffset.UtcNow.AddMinutes(10);
        await store.StoreAsync(new MagicLinkToken
        {
            TokenHash = "hash-race", Email = "a@example.com", ExpiresAt = expires.ToString("O"), Ttl = expires.ToUnixTimeSeconds(),
        });

        var winners = await CountWinnersAsync(8, async () => await store.ConsumeAsync("hash-race") is not null);

        Assert.Equal(1, winners);
    }

    [SkippableFact]
    public async Task A_passkey_challenge_is_given_to_one_of_many_callers_at_once()
    {
        var store = new EfCoreChallengeStore(_factory);
        var expires = DateTimeOffset.UtcNow.AddMinutes(5);
        await store.CreateAsync(new PasskeyChallenge
        {
            ChallengeId = "challenge-race", Challenge = "c", UserId = "u1",
            ExpiresAt = expires.ToString("O"), Ttl = expires.ToUnixTimeSeconds(),
        });

        var winners = await CountWinnersAsync(8, async () => await store.ConsumeAsync("challenge-race") is not null);

        Assert.Equal(1, winners);
    }

    [SkippableFact]
    public async Task A_magic_link_send_limit_holds_when_many_sends_arrive_at_once()
    {
        // The first sends also race to create the row, so the guarded insert and the retry run too.
        var store = new EfCoreMagicLinkStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 10 };

        var accepted = await CountWinnersAsync(12, () => store.TryCountSendAsync("a@example.com", limit));

        Assert.Equal(3, accepted);
        Assert.False(await store.TryCountSendAsync("a@example.com", limit));
    }
}
