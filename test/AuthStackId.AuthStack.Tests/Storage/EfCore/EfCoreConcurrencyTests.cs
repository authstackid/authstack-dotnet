using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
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

/// <summary>The single-use operations again, with a connection of their own for every caller, as a real
/// store's contexts have, so the callers really run at once.</summary>
public class EfCoreSingleUseTests : IDisposable
{
    private readonly IDbContextFactory<AuthStackDbContext> _factory;
    private readonly Action _cleanup;

    public EfCoreSingleUseTests()
    {
        (_factory, _cleanup) = EfCoreTestDb.CreateFileBackedFactory();
    }

    public void Dispose() => _cleanup();

    private static async Task<int> CountWinnersAsync(int callers, Func<Task<bool>> attempt) =>
        (await Task.WhenAll(Enumerable.Range(0, callers).Select(_ => Task.Run(attempt)))).Count(won => won);

    [Fact]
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

    [Fact]
    public async Task A_passkey_challenge_is_given_to_one_of_many_callers_at_once()
    {
        var store = new EfCoreChallengeStore(_factory);
        var expires = DateTimeOffset.UtcNow.AddMinutes(5);
        await store.CreateAsync(new PasskeyChallenge
        {
            ChallengeId = "challenge-race", Challenge = "c", UserId = "u1", Email = "a@example.com",
            ExpiresAt = expires.ToString("O"), Ttl = expires.ToUnixTimeSeconds(),
        });

        var winners = await CountWinnersAsync(8, async () => await store.ConsumeAsync("challenge-race") is not null);

        Assert.Equal(1, winners);
    }

    [Fact]
    public async Task An_email_code_is_spent_by_one_of_many_callers_at_once()
    {
        var store = new EfCoreChallengeStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await store.PutEmailCodeAsync("a@example.com", "code-hash", DateTimeOffset.UtcNow.AddMinutes(10), limit);

        var winners = await CountWinnersAsync(8, () => store.ConsumeEmailCodeAsync("a@example.com", "code-hash"));

        Assert.Equal(1, winners);
    }

    [Fact]
    public async Task A_magic_link_send_limit_holds_when_many_sends_arrive_at_once()
    {
        // The first sends also race to create the row, so the guarded insert and the retry run too.
        var store = new EfCoreMagicLinkStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 10 };

        var accepted = await CountWinnersAsync(12, () => store.TryCountSendAsync("a@example.com", limit));

        Assert.Equal(3, accepted);
        Assert.False(await store.TryCountSendAsync("a@example.com", limit));
    }

    [Fact]
    public async Task An_email_code_send_limit_holds_when_many_sends_arrive_at_once()
    {
        var store = new EfCoreChallengeStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        var expires = DateTimeOffset.UtcNow.AddMinutes(10);

        var accepted = await CountWinnersAsync(12, () => store.PutEmailCodeAsync("a@example.com", "code-hash", expires, limit));

        Assert.Equal(3, accepted);
        Assert.False(await store.PutEmailCodeAsync("a@example.com", "code-hash", expires, limit));
    }

    [Fact]
    public async Task Many_guesses_at_once_take_no_more_tries_than_the_attempt_limit_allows()
    {
        // 39 guesses start together. Each takes a try before it may look at the code, and only
        // MaxAttempts tries exist, so only that many guesses are ever checked. Checking first and counting the
        // miss afterwards let every guess that started together see a count still under the limit.
        var store = new EfCoreChallengeStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await store.PutEmailCodeAsync("a@example.com", "code-hash", DateTimeOffset.UtcNow.AddMinutes(10), limit);

        await Task.WhenAll(Enumerable.Range(0, 39).Select(_ => Task.Run(() => store.ConsumeEmailCodeAsync("a@example.com", "wrong"))));

        using var context = _factory.CreateDbContext();
        var row = context.PasskeyEmailCodes.AsNoTracking().Single(c => c.Email == "a@example.com");
        Assert.Equal(PasskeyEmailCodeLimits.MaxAttempts, row.Attempts);
        Assert.False(await store.ConsumeEmailCodeAsync("a@example.com", "code-hash"));
    }

    [Fact]
    public async Task An_expired_email_code_takes_no_try_and_is_refused_even_when_right()
    {
        var store = new EfCoreChallengeStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await store.PutEmailCodeAsync("a@example.com", "code-hash", DateTimeOffset.UtcNow.AddMinutes(-1), limit);

        Assert.False(await store.ConsumeEmailCodeAsync("a@example.com", "code-hash"));
    }

    [Fact]
    public async Task Wrong_email_codes_made_at_once_all_count_against_the_attempts()
    {
        var store = new EfCoreChallengeStore(_factory);
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await store.PutEmailCodeAsync("a@example.com", "code-hash", DateTimeOffset.UtcNow.AddMinutes(10), limit);

        await Task.WhenAll(Enumerable.Range(0, PasskeyEmailCodeLimits.MaxAttempts)
            .Select(_ => Task.Run(() => store.ConsumeEmailCodeAsync("a@example.com", "wrong"))));

        // The attempts are used up, so the right code is refused too.
        Assert.False(await store.ConsumeEmailCodeAsync("a@example.com", "code-hash"));
    }
}
