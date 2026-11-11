using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage.Redis;

/// <summary>The session store against a real Redis, for what the mocked tests cannot see: the
/// per-user index of session ids, and the Lua that keeps it right. The rotation tombstone lives
/// one second here, so a test can wait it out.</summary>
public class RedisSessionIndexTests : IAsyncLifetime
{
    private const string UserId = "user-1";

    private RedisTestServer? _server;
    private RedisSessionStore? _sut;

    public async Task InitializeAsync()
    {
        _server = await RedisTestServer.ConnectAsync();
        _sut = new RedisSessionStore(
            _server.Mux,
            _server.Options(rotationTombstoneTtl: TimeSpan.FromSeconds(1)),
            Options.Create(new AuthStackOptions { SessionIdleMinutes = 30 }));
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    private string SessionKeyPrefix => $"{_server!.KeyPrefix}session:";

    private string SessionKey(string sessionId) => SessionKeyPrefix + SecretKey.Of(sessionId);

    /// <summary>What the user's index holds for these sessions: the hashes of their ids, in order.</summary>
    private static string[] Indexed(params string[] sessionIds) => sessionIds.Select(SecretKey.Of).Order().ToArray();

    private string IndexKey(string userId = UserId) => $"{_server!.KeyPrefix}user_sessions:{userId}";

    private Task<AuthStackSession> CreateAsync(string sessionId, string userId = UserId) =>
        _sut!.CreateAsync(userId, sessionId, "google", DateTimeOffset.UtcNow.ToString("O"));

    /// <summary>What /refresh does: creates the successor, then marks the old session rotated.</summary>
    private async Task RefreshAsync(string sessionId, string successorId)
    {
        await CreateAsync(successorId);
        Assert.True(await _sut!.MarkRotatedAsync(sessionId, successorId));
    }

    private async Task<string[]> IndexAsync(string userId = UserId) =>
        (await _server!.Database.SetMembersAsync(IndexKey(userId))).Select(id => id.ToString()).Order().ToArray();

    [SkippableFact]
    public async Task Create_IndexesTheSession_AndTheIndexExpiresWithTheIdleTimeout()
    {
        var session = await CreateAsync("s1");

        Assert.Equal(Indexed("s1"), await IndexAsync());
        Assert.Equal("s1", (await _sut!.GetAsync("s1"))!.SessionId);
        Assert.Equal(session.ExpiresAt, (await _sut.GetAsync("s1"))!.ExpiresAt);
        foreach (var key in new[] { SessionKey("s1"), IndexKey() })
        {
            var ttl = await _server!.Database.KeyTimeToLiveAsync(key);
            Assert.InRange(ttl!.Value, TimeSpan.FromMinutes(29), TimeSpan.FromMinutes(30));
        }
    }

    [SkippableFact]
    public async Task Delete_RemovesTheSessionFromTheIndex()
    {
        await CreateAsync("s1");
        await CreateAsync("s2");

        await _sut!.DeleteAsync("s1");

        Assert.Null(await _sut.GetAsync("s1"));
        Assert.Equal(Indexed("s2"), await IndexAsync());
    }

    [SkippableFact]
    public async Task Delete_OfAnUnknownSession_ChangesNothing()
    {
        await CreateAsync("s1");

        await _sut!.DeleteAsync("nobody");

        Assert.Equal(Indexed("s1"), await IndexAsync());
    }

    [SkippableFact]
    public async Task Refresh_KeepsTheTombstoneIndexedWhileItLives()
    {
        await CreateAsync("s1");

        await RefreshAsync("s1", "s2");

        Assert.Equal(Indexed("s1", "s2"), await IndexAsync());
    }

    [SkippableFact]
    public async Task Refresh_AfterManyRefreshes_IndexHoldsOnlyLiveSessions()
    {
        await CreateAsync("s0");
        for (var i = 0; i < 25; i++)
            await RefreshAsync($"s{i}", $"s{i + 1}");

        // The 25 tombstones are gone once their second is up; the next sign-in sweeps them out.
        await Task.Delay(TimeSpan.FromSeconds(2));
        await CreateAsync("other-device");

        Assert.Equal(Indexed("other-device", "s25"), await IndexAsync());
    }

    [SkippableFact]
    public async Task DeleteAllForUser_LeavesNoSessionAndNoIndex_ForThatUser()
    {
        await CreateAsync("s1");
        await CreateAsync("s2");
        await CreateAsync("s3", userId: "user-2");

        await _sut!.DeleteAllForUserAsync(UserId);

        Assert.Null(await _sut.GetAsync("s1"));
        Assert.Null(await _sut.GetAsync("s2"));
        Assert.False(await _server!.Database.KeyExistsAsync(IndexKey()));
        Assert.NotNull(await _sut.GetAsync("s3"));
        Assert.Equal(Indexed("s3"), await IndexAsync("user-2"));
    }

    [SkippableFact]
    public async Task DeleteAllForUser_AlsoDeletesTombstones()
    {
        await CreateAsync("s1");
        await RefreshAsync("s1", "s2");

        await _sut!.DeleteAllForUserAsync(UserId);

        Assert.Empty(await _server!.KeysAsync());
    }

    [SkippableFact]
    public async Task DeleteAllForUser_WhileSessionsAreCreated_LeavesNoSessionOutsideTheIndex()
    {
        // A session that is live but not in the index would survive "sign out everywhere" for good.
        // The creates and the deletes race on purpose; whichever order they land in, every session
        // left must be in the index.
        var creators = Enumerable.Range(0, 3).Select(creator => Task.Run(async () =>
        {
            for (var i = 0; i < 300; i++)
                await CreateAsync($"s{creator}-{i}");
        }));
        var deleter = Task.Run(async () =>
        {
            for (var i = 0; i < 100; i++)
                await _sut!.DeleteAllForUserAsync(UserId);
        });
        await Task.WhenAll(creators.Append(deleter));

        var indexed = await IndexAsync();
        var live = (await _server!.KeysAsync("session:*"))
            .Select(key => key.ToString()[SessionKeyPrefix.Length..])
            .Order()
            .ToArray();
        Assert.Empty(live.Except(indexed));
    }
}
