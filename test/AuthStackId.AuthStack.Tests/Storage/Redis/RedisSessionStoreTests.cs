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

    /// <summary>A session is keyed by the hash of its id, and the user's index lists those hashes.</summary>
    private static string SessionKey(string sessionId) => $"authstack:session:{SecretKey.Of(sessionId)}";

    private static RedisValue Member(string sessionId) => SecretKey.Of(sessionId);

    [Fact]
    public async Task GetAsync_ReturnsSession()
    {
        var stored = new AuthStackSession
        {
            SessionId = "session-1", UserId = "user-1", Provider = "google",
            LoginAt = LoginAt(), ExpiresAt = DateTimeOffset.UtcNow.AddDays(30).ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        _mockDb.Setup(d => d.StringGetAsync(SessionKey("session-1"), CommandFlags.None))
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
        _mockDb.Setup(d => d.StringGetAsync(SessionKey("session-1"), CommandFlags.None))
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
            .ReturnsAsync([Member("s-older"), Member("s-newer")]);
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
            .ReturnsAsync([Member("s-live"), Member("s-rotated"), Member("s-expired")]);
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
