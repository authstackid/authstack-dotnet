using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using Microsoft.Extensions.Options;
using Moq;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Tests.Storage.Redis;

public class RedisSessionStoreTests
{
    private readonly Mock<IDatabase> _mockDb = new();
    private readonly Mock<IConnectionMultiplexer> _mockMux = new();
    private readonly RedisSessionStore _sut;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public RedisSessionStoreTests()
    {
        _mockMux.Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(_mockDb.Object);
        _sut = new RedisSessionStore(
            _mockMux.Object,
            Options.Create(new RedisOptions { KeyPrefix = "authstack:", RotationTombstoneTtl = TimeSpan.FromSeconds(60) }),
            Options.Create(new AuthStackOptions { SessionIdleMinutes = 43200 }));
    }

    private static string LoginAt() => DateTimeOffset.UtcNow.ToString("O");

    [Fact]
    public async Task CreateAsync_SetsKeyWithTtl()
    {
        AuthStackSession? captured = null;
        Expiration capturedExpiry = Expiration.Default;

        // In StackExchange.Redis 2.13, StringSetAsync(key, value, TimeSpan) resolves to the
        // (Expiration, ValueCondition, CommandFlags) overload.
        _mockDb.Setup(d => d.StringSetAsync(
            It.IsAny<RedisKey>(), It.IsAny<RedisValue>(),
            It.IsAny<Expiration>(), It.IsAny<ValueCondition>(), It.IsAny<CommandFlags>()))
            .Callback<RedisKey, RedisValue, Expiration, ValueCondition, CommandFlags>((_, v, e, _, _) =>
            {
                captured = JsonSerializer.Deserialize<AuthStackSession>(v.ToString(), JsonOptions);
                capturedExpiry = e;
            })
            .ReturnsAsync(true);
        _mockDb.Setup(d => d.SetAddAsync(It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        var session = await _sut.CreateAsync("user-1", "session-1", "google", LoginAt());

        Assert.Equal("session-1", captured!.SessionId);
        Assert.Equal("user-1", captured.UserId);
        // Expiration.ToString() returns "EX <seconds>", verify ~30 days TTL
        Assert.False(capturedExpiry.Equals(Expiration.Default));
        var expiryStr = capturedExpiry.ToString(); // e.g. "EX 2592000"
        var seconds = long.Parse(expiryStr.Split(' ')[1]);
        Assert.True(seconds > 43190L * 60);
        Assert.Equal("session-1", session.SessionId);
    }

    [Fact]
    public async Task GetAsync_ReturnsSession()
    {
        var stored = new AuthStackSession
        {
            SessionId = "session-1", UserId = "user-1", Provider = "google",
            LoginAt = LoginAt(), ExpiresAt = DateTimeOffset.UtcNow.AddDays(30).ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        _mockDb.Setup(d => d.StringGetAsync("authstack:session:session-1", CommandFlags.None))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(stored, JsonOptions));

        var result = await _sut.GetAsync("session-1");

        Assert.NotNull(result);
        Assert.Equal("session-1", result.SessionId);
        Assert.Equal("user-1", result.UserId);
    }

    [Fact]
    public async Task GetAsync_Expired_ReturnsNull()
    {
        var expired = new AuthStackSession
        {
            SessionId = "session-1", UserId = "user-1", Provider = "google",
            LoginAt = LoginAt(), ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        _mockDb.Setup(d => d.StringGetAsync("authstack:session:session-1", CommandFlags.None))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(expired, JsonOptions));

        var result = await _sut.GetAsync("session-1");
        Assert.Null(result);
    }

    [Fact]
    public async Task MarkRotatedAsync_FirstCaller_ReturnsTrue()
    {
        _mockDb.Setup(d => d.ScriptEvaluateAsync(
            It.IsAny<string>(), It.IsAny<RedisKey[]>(), It.IsAny<RedisValue[]>(), CommandFlags.None))
            .ReturnsAsync(RedisResult.Create(1L));

        Assert.True(await _sut.MarkRotatedAsync("session-1", "session-2"));
    }

    [Fact]
    public async Task MarkRotatedAsync_AlreadyRotated_ReturnsFalse()
    {
        _mockDb.Setup(d => d.ScriptEvaluateAsync(
            It.IsAny<string>(), It.IsAny<RedisKey[]>(), It.IsAny<RedisValue[]>(), CommandFlags.None))
            .ReturnsAsync(RedisResult.Create(0L));

        Assert.False(await _sut.MarkRotatedAsync("session-1", "session-2"));
    }

    [Fact]
    public async Task MarkRotatedAsync_PassesSuccessorSessionIdToScript()
    {
        RedisValue[]? capturedArgs = null;
        _mockDb.Setup(d => d.ScriptEvaluateAsync(
            It.IsAny<string>(), It.IsAny<RedisKey[]>(), It.IsAny<RedisValue[]>(), CommandFlags.None))
            .Callback<string, RedisKey[], RedisValue[], CommandFlags>((_, _, args, _) => capturedArgs = args)
            .ReturnsAsync(RedisResult.Create(1L));

        await _sut.MarkRotatedAsync("session-1", "session-2");

        Assert.NotNull(capturedArgs);
        Assert.Equal("session-2", capturedArgs[0].ToString());
    }

    [Fact]
    public async Task DeleteAllForUserAsync_DeletesAllSessionKeys()
    {
        var sessionIds = new RedisValue[] { "session-1", "session-2" };
        _mockDb.Setup(d => d.SetMembersAsync("authstack:user_sessions:user-1", CommandFlags.None))
            .ReturnsAsync(sessionIds);

        var mockBatch = new Mock<IBatch>();
        mockBatch.Setup(b => b.KeyDeleteAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .Returns(Task.FromResult(true));
        _mockDb.Setup(d => d.CreateBatch(null)).Returns(mockBatch.Object);

        await _sut.DeleteAllForUserAsync("user-1");

        mockBatch.Verify(b => b.KeyDeleteAsync("authstack:session:session-1", CommandFlags.None), Times.Once);
        mockBatch.Verify(b => b.KeyDeleteAsync("authstack:session:session-2", CommandFlags.None), Times.Once);
        mockBatch.Verify(b => b.KeyDeleteAsync("authstack:user_sessions:user-1", CommandFlags.None), Times.Once);
        mockBatch.Verify(b => b.Execute(), Times.Once);
    }

    [Fact]
    public async Task DeleteAsync_RemovesKey()
    {
        _mockDb.Setup(d => d.KeyDeleteAsync("authstack:session:session-1", CommandFlags.None))
            .ReturnsAsync(true);

        await _sut.DeleteAsync("session-1");

        _mockDb.Verify(d => d.KeyDeleteAsync("authstack:session:session-1", CommandFlags.None), Times.Once);
    }

    [Fact]
    public async Task GetActiveSessionsAsync_ReturnsLiveSessionsNewestFirst()
    {
        var now = DateTimeOffset.UtcNow;
        var older = new AuthStackSession
        {
            SessionId = "s-older", UserId = "user-1", Provider = "google",
            LoginAt = now.AddMinutes(-5).ToString("O"), ExpiresAt = now.AddDays(1).ToString("O"),
            CreatedAt = now.ToString("O")
        };
        var newer = new AuthStackSession
        {
            SessionId = "s-newer", UserId = "user-1", Provider = "google",
            LoginAt = now.ToString("O"), ExpiresAt = now.AddDays(1).ToString("O"),
            CreatedAt = now.ToString("O")
        };

        _mockDb.Setup(d => d.SetMembersAsync("authstack:user_sessions:user-1", CommandFlags.None))
            .ReturnsAsync([(RedisValue)"s-older", (RedisValue)"s-newer"]);
        _mockDb.Setup(d => d.StringGetAsync(It.IsAny<RedisKey[]>(), CommandFlags.None))
            .ReturnsAsync([
                (RedisValue)JsonSerializer.Serialize(older, JsonOptions),
                (RedisValue)JsonSerializer.Serialize(newer, JsonOptions),
            ]);

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Equal(["s-newer", "s-older"], active.Select(s => s.SessionId));
    }

    [Fact]
    public async Task GetActiveSessionsAsync_ExcludesRotatedAndExpired()
    {
        var now = DateTimeOffset.UtcNow;
        var live = new AuthStackSession
        {
            SessionId = "s-live", UserId = "user-1", Provider = "google",
            LoginAt = now.ToString("O"), ExpiresAt = now.AddDays(1).ToString("O"), CreatedAt = now.ToString("O")
        };
        var rotated = new AuthStackSession
        {
            SessionId = "s-rotated", UserId = "user-1", Provider = "google", IsRotated = true,
            LoginAt = now.ToString("O"), ExpiresAt = now.AddMinutes(5).ToString("O"), CreatedAt = now.ToString("O")
        };
        var expired = new AuthStackSession
        {
            SessionId = "s-expired", UserId = "user-1", Provider = "google",
            LoginAt = now.ToString("O"), ExpiresAt = now.AddMinutes(-1).ToString("O"), CreatedAt = now.ToString("O")
        };

        _mockDb.Setup(d => d.SetMembersAsync("authstack:user_sessions:user-1", CommandFlags.None))
            .ReturnsAsync([(RedisValue)"s-live", (RedisValue)"s-rotated", (RedisValue)"s-expired"]);
        _mockDb.Setup(d => d.StringGetAsync(It.IsAny<RedisKey[]>(), CommandFlags.None))
            .ReturnsAsync([
                (RedisValue)JsonSerializer.Serialize(live, JsonOptions),
                (RedisValue)JsonSerializer.Serialize(rotated, JsonOptions),
                (RedisValue)JsonSerializer.Serialize(expired, JsonOptions),
            ]);

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Equal(["s-live"], active.Select(s => s.SessionId));
    }

    [Fact]
    public async Task GetActiveSessionsAsync_NoMembers_ReturnsEmptyWithoutFetching()
    {
        _mockDb.Setup(d => d.SetMembersAsync("authstack:user_sessions:user-1", CommandFlags.None))
            .ReturnsAsync([]);

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Empty(active);
        _mockDb.Verify(d => d.StringGetAsync(It.IsAny<RedisKey[]>(), It.IsAny<CommandFlags>()), Times.Never);
    }
}
