using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCoreSessionStoreTests : IDisposable
{
    public sealed class Sqlite() : EfCoreSessionStoreTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreSessionStoreTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreSessionStoreTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;
    private readonly IDbContextFactory<AuthStackDbContext> _factory;
    private readonly EfCoreSessionStore _sut;

    private EfCoreSessionStoreTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        _factory = _db.Factory;
        _sut = MakeStore(_factory);
    }

    public void Dispose() => _db.Dispose();

    private static EfCoreSessionStore MakeStore(
        IDbContextFactory<AuthStackDbContext> factory,
        int sessionIdleMinutes = 43200,
        TimeSpan? tombstoneTtl = null) =>
        new(factory,
            Options.Create(new AuthStackOptions { SessionIdleMinutes = sessionIdleMinutes }),
            Options.Create(new EfCoreOptions { RotationTombstoneTtl = tombstoneTtl ?? TimeSpan.FromSeconds(60) }));

    private static string LoginAt() => DateTimeOffset.UtcNow.ToString("O");

    [SkippableFact]
    public async Task CreateAndGetAsync_ReturnsSession()
    {
        var session = await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());
        var result = await _sut.GetAsync("session-1");
        Assert.NotNull(result);
        Assert.Equal("session-1", result.SessionId);
        Assert.Equal("user-1", result.UserId);
        Assert.Equal("google", result.Provider);
        Assert.Equal(session.LoginAt, result.LoginAt);
    }

    [SkippableFact]
    public async Task GetAsync_Expired_ReturnsNull()
    {
        // SessionIdleMinutes = -1 sets ExpiresAt one minute in the past
        var expiredStore = MakeStore(_factory, sessionIdleMinutes: -1);
        await expiredStore.CreateAsync("user-1", "session-expired", "google", LoginAt());
        var result = await _sut.GetAsync("session-expired");
        Assert.Null(result);
    }

    [SkippableFact]
    public async Task MarkRotatedAsync_FirstCaller_ReturnsTrue()
    {
        await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());
        Assert.True(await _sut.MarkRotatedAsync("session-1", "session-2"));
    }

    [SkippableFact]
    public async Task MarkRotatedAsync_AlreadyRotated_ReturnsFalse()
    {
        await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());
        await _sut.MarkRotatedAsync("session-1", "session-2");
        Assert.False(await _sut.MarkRotatedAsync("session-1", "session-3"));
    }

    [SkippableFact]
    public async Task MarkRotatedAsync_RecordsSuccessorAndRotatedAt()
    {
        await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());
        await _sut.MarkRotatedAsync("session-1", "session-2");

        var tombstone = await _sut.GetAsync("session-1");
        Assert.NotNull(tombstone);
        Assert.True(tombstone.IsRotated);
        Assert.Equal("session-2", tombstone.SuccessorSessionId);
        Assert.True(DateTimeOffset.Parse(tombstone.RotatedAt!) > DateTimeOffset.UtcNow.AddMinutes(-1));
    }

    [SkippableFact]
    public async Task DeleteAsync_RemovesSession()
    {
        await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());
        await _sut.DeleteAsync("session-1");
        Assert.Null(await _sut.GetAsync("session-1"));
    }

    [SkippableFact]
    public async Task DeleteAllForUserAsync_RemovesAllSessions()
    {
        await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());
        await _sut.CreateAsync("user-1", "session-2", "github", LoginAt());
        await _sut.DeleteAllForUserAsync("user-1");
        Assert.Null(await _sut.GetAsync("session-1"));
        Assert.Null(await _sut.GetAsync("session-2"));
    }

    [SkippableFact]
    public async Task CreateAsync_CredentialId_IsRoundTrippedAndKeptOnTheTombstone()
    {
        await _sut.CreateAsync("user-1", "session-1", "passkey", LoginAt(), "cred-1");
        await _sut.CreateAsync("user-1", "session-2", "google", LoginAt());

        await _sut.MarkRotatedAsync("session-1", "session-1b");

        Assert.Equal("cred-1", (await _sut.GetAsync("session-1"))!.CredentialId);
        Assert.Null((await _sut.GetAsync("session-2"))!.CredentialId);
    }

    [SkippableFact]
    public async Task DeleteAllForCredentialAsync_RemovesItsSessionsAndTombstonesOnly()
    {
        await _sut.CreateAsync("user-1", "session-rotated", "passkey", LoginAt(), "cred-1");
        await _sut.MarkRotatedAsync("session-rotated", "session-live");
        await _sut.CreateAsync("user-1", "session-live", "passkey", LoginAt(), "cred-1");
        await _sut.CreateAsync("user-1", "session-other-passkey", "passkey", LoginAt(), "cred-2");
        await _sut.CreateAsync("user-1", "session-google", "google", LoginAt());
        await _sut.CreateAsync("user-2", "session-other-user", "passkey", LoginAt(), "cred-1");

        await _sut.DeleteAllForCredentialAsync("user-1", "cred-1");

        Assert.Null(await _sut.GetAsync("session-rotated"));
        Assert.Null(await _sut.GetAsync("session-live"));
        Assert.NotNull(await _sut.GetAsync("session-other-passkey"));
        Assert.NotNull(await _sut.GetAsync("session-google"));
        Assert.NotNull(await _sut.GetAsync("session-other-user"));
    }

    [SkippableFact]
    public async Task GetActiveSessionsAsync_ExcludesOtherUsersAndRotated()
    {
        await _sut.CreateAsync("user-1", "session-live", "google", LoginAt());
        await _sut.CreateAsync("user-1", "session-rotated", "google", LoginAt());
        await _sut.MarkRotatedAsync("session-rotated", "session-live");
        await _sut.CreateAsync("user-2", "session-other-user", "google", LoginAt());

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Equal(["session-live"], active.Select(s => s.SessionId));
    }

    [SkippableFact]
    public async Task GetActiveSessionsAsync_NewestFirst()
    {
        var now = DateTimeOffset.UtcNow;
        await _sut.CreateAsync("user-1", "session-older", "google", now.AddMinutes(-5).ToString("O"));
        await _sut.CreateAsync("user-1", "session-newer", "google", now.ToString("O"));

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Equal(["session-newer", "session-older"], active.Select(s => s.SessionId));
    }
}
