using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using Microsoft.Extensions.Options;
using Moq;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Tests.Storage.Redis;

public class RedisMagicLinkStoreTests
{
    private readonly Mock<IDatabase> _mockDb = new();
    private readonly Mock<IConnectionMultiplexer> _mockMux = new();
    private readonly RedisMagicLinkStore _sut;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public RedisMagicLinkStoreTests()
    {
        _mockMux.Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(_mockDb.Object);
        _sut = new RedisMagicLinkStore(
            _mockMux.Object,
            Options.Create(new RedisOptions { KeyPrefix = "authstack:" }));
    }

    private static MagicLinkToken MakeToken(string hash, int minutesFromNow = 10) => new()
    {
        TokenHash = hash,
        Email = "user@example.com",
        ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow).ToString("O"),
        Ttl = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow).ToUnixTimeSeconds()
    };

    [Fact]
    public async Task StoreAsync_SetsKeyWithTtl()
    {
        Expiration capturedExpiry = Expiration.Default;
        // In StackExchange.Redis 2.13, StringSetAsync(key, value, TimeSpan) resolves to the
        // (Expiration, ValueCondition, CommandFlags) overload.
        _mockDb.Setup(d => d.StringSetAsync(
            It.IsAny<RedisKey>(), It.IsAny<RedisValue>(),
            It.IsAny<Expiration>(), It.IsAny<ValueCondition>(), It.IsAny<CommandFlags>()))
            .Callback<RedisKey, RedisValue, Expiration, ValueCondition, CommandFlags>((_, _, e, _, _) => capturedExpiry = e)
            .ReturnsAsync(true);

        await _sut.StoreAsync(MakeToken("hash-1", minutesFromNow: 10));

        // Expiration.ToString() returns "EX <seconds>"
        Assert.False(capturedExpiry.Equals(Expiration.Default));
        var seconds = long.Parse(capturedExpiry.ToString().Split(' ')[1]);
        Assert.True(seconds > 9 * 60);
    }

    [Fact]
    public async Task ConsumeAsync_GetDel_ReturnsToken()
    {
        var token = MakeToken("hash-1");
        _mockDb.Setup(d => d.StringGetDeleteAsync("authstack:magiclink:hash-1", CommandFlags.None))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(token, JsonOptions));

        var result = await _sut.ConsumeAsync("hash-1");

        Assert.NotNull(result);
        Assert.Equal("hash-1", result.TokenHash);
        Assert.Equal("user@example.com", result.Email);
    }

    [Fact]
    public async Task ConsumeAsync_AlreadyConsumed_ReturnsNull()
    {
        // GETDEL returns nil when key no longer exists (already consumed)
        _mockDb.Setup(d => d.StringGetDeleteAsync("authstack:magiclink:hash-1", CommandFlags.None))
            .ReturnsAsync(RedisValue.Null);

        var result = await _sut.ConsumeAsync("hash-1");
        Assert.Null(result);
    }

    [Fact]
    public async Task ConsumeAsync_Expired_ReturnsNull()
    {
        var expired = MakeToken("hash-expired", minutesFromNow: -1);
        _mockDb.Setup(d => d.StringGetDeleteAsync("authstack:magiclink:hash-expired", CommandFlags.None))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(expired, JsonOptions));

        var result = await _sut.ConsumeAsync("hash-expired");
        Assert.Null(result);
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    public async Task TryCountSendAsync_ReturnsWhatTheScriptSays(int scriptResult, bool expected)
    {
        _mockDb.Setup(d => d.ScriptEvaluateAsync(
            It.IsAny<string>(), It.IsAny<RedisKey[]>(), It.IsAny<RedisValue[]>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(RedisResult.Create((RedisValue)scriptResult, ResultType.Integer));

        var counted = await _sut.TryCountSendAsync("user@example.com", new SendLimitOptions { MaxSends = 3, WindowMinutes = 10 });

        Assert.Equal(expected, counted);
    }

    [Fact]
    public async Task TryCountSendAsync_PassesTheEmailsKeyAndTheLimit()
    {
        RedisKey[]? keys = null;
        RedisValue[]? values = null;
        _mockDb.Setup(d => d.ScriptEvaluateAsync(
            It.IsAny<string>(), It.IsAny<RedisKey[]>(), It.IsAny<RedisValue[]>(), It.IsAny<CommandFlags>()))
            .Callback<string, RedisKey[], RedisValue[], CommandFlags>((_, k, v, _) => (keys, values) = (k, v))
            .ReturnsAsync(RedisResult.Create((RedisValue)1, ResultType.Integer));

        await _sut.TryCountSendAsync("user@example.com", new SendLimitOptions { MaxSends = 3, WindowMinutes = 10 });

        Assert.Equal("authstack:magiclink_sends:user@example.com", (string?)Assert.Single(keys!));
        Assert.Equal([3, 600], values!.Select(v => (long)v));
    }
}
