using System.Text.Json;
using System.Text.Json.Serialization;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using Microsoft.Extensions.Options;
using Moq;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Tests.Storage.Redis;

public class RedisStateStoreTests
{
    private readonly Mock<IDatabase> _mockDb = new();
    private readonly Mock<IConnectionMultiplexer> _mockMux = new();
    private readonly RedisStateStore _sut;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        // Must match RedisStateStore, which writes EmailVerification as its name.
        Converters = { new JsonStringEnumConverter() }
    };

    public RedisStateStoreTests()
    {
        _mockMux.Setup(m => m.GetDatabase(It.IsAny<int>(), It.IsAny<object>())).Returns(_mockDb.Object);
        _sut = new RedisStateStore(
            _mockMux.Object,
            Options.Create(new RedisOptions { KeyPrefix = "authstack:" }));
    }

    private AuthStackState MakeState(string token, string? codeVerifier = null) => new()
    {
        StateToken = token,
        CodeVerifier = codeVerifier,
        ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10).ToString("O"),
        Ttl = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds(),
        CreatedAt = DateTimeOffset.UtcNow.ToString("O")
    };

    // In StackExchange.Redis 2.13, StringSetAsync(key, value, TimeSpan) resolves to the
    // new (Expiration, ValueCondition, CommandFlags) overload — not the old (TimeSpan?, When, CommandFlags).
    private void SetupStringSet(Action<RedisKey, RedisValue, Expiration, ValueCondition, CommandFlags>? callback = null)
    {
        if (callback is not null)
        {
            _mockDb.Setup(d => d.StringSetAsync(
                It.IsAny<RedisKey>(), It.IsAny<RedisValue>(),
                It.IsAny<Expiration>(), It.IsAny<ValueCondition>(), It.IsAny<CommandFlags>()))
                .Callback(callback)
                .ReturnsAsync(true);
        }
        else
        {
            _mockDb.Setup(d => d.StringSetAsync(
                It.IsAny<RedisKey>(), It.IsAny<RedisValue>(),
                It.IsAny<Expiration>(), It.IsAny<ValueCondition>(), It.IsAny<CommandFlags>()))
                .ReturnsAsync(true);
        }
    }

    // StringSetAsync(key, value, ttl, When.NotExists) — 4 explicit args — resolves to 4-arg overload.
    private void SetupStringSet4(When when, bool returns) =>
        _mockDb.Setup(d => d.StringSetAsync(
            It.IsAny<RedisKey>(), It.IsAny<RedisValue>(), It.IsAny<TimeSpan?>(),
            It.Is<When>(w => w == when)))
            .ReturnsAsync(returns);

    [Fact]
    public async Task CreateAndGetAsync_ReturnsState()
    {
        AuthStackState? captured = null;
        SetupStringSet((_, v, _, _, _) =>
            captured = JsonSerializer.Deserialize<AuthStackState>(v.ToString(), JsonOptions));
        _mockDb.Setup(d => d.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(() => (RedisValue)JsonSerializer.Serialize(captured, JsonOptions));

        await _sut.CreateAsync("state-1");
        var result = await _sut.GetAsync("state-1");

        Assert.NotNull(result);
        Assert.Equal("state-1", result.StateToken);
    }

    [Fact]
    public async Task CreateAsync_WithCodeVerifier_RoundTrips()
    {
        AuthStackState? captured = null;
        SetupStringSet((_, v, _, _, _) =>
            captured = JsonSerializer.Deserialize<AuthStackState>(v.ToString(), JsonOptions));

        await _sut.CreateAsync("state-pkce", codeVerifier: "pkce-verifier");

        Assert.Equal("pkce-verifier", captured!.CodeVerifier);
    }

    [Fact]
    public async Task CreateAsync_WithoutCodeVerifier_IsNull()
    {
        AuthStackState? captured = null;
        SetupStringSet((_, v, _, _, _) =>
            captured = JsonSerializer.Deserialize<AuthStackState>(v.ToString(), JsonOptions));

        await _sut.CreateAsync("state-no-pkce");

        Assert.Null(captured!.CodeVerifier);
    }

    [Fact]
    public async Task DeleteAsync_RemovesKey()
    {
        _mockDb.Setup(d => d.KeyDeleteAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync(true);

        await _sut.DeleteAsync("state-1");

        _mockDb.Verify(d => d.KeyDeleteAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()), Times.Once);
    }

    [Fact]
    public async Task TryMarkStateJtiConsumedAsync_SetNx_FirstCall_ReturnsTrue()
    {
        SetupStringSet4(When.NotExists, returns: true);
        Assert.True(await _sut.TryMarkStateJtiConsumedAsync("jti-1"));
    }

    [Fact]
    public async Task TryMarkStateJtiConsumedAsync_SetNx_SecondCall_ReturnsFalse()
    {
        SetupStringSet4(When.NotExists, returns: false);
        Assert.False(await _sut.TryMarkStateJtiConsumedAsync("jti-1"));
    }

    [Fact]
    public async Task PendAsync_SetsEmailAndProvider()
    {
        var state = MakeState("state-1");
        _mockDb.Setup(d => d.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(state, JsonOptions));

        AuthStackState? saved = null;
        SetupStringSet((_, v, _, _, _) =>
            saved = JsonSerializer.Deserialize<AuthStackState>(v.ToString(), JsonOptions));

        await _sut.PendAsync("state-1", "google",
            new AuthStackUserInfo("user@example.com", "User", EmailVerification.VerifiedClaim, "subject-1"));

        Assert.Equal("user@example.com", saved!.Email);
        Assert.Equal("User", saved.Name);
        Assert.Equal("google", saved.Provider);
        Assert.Equal(EmailVerification.VerifiedClaim, saved.VerifiedBy);
        Assert.Equal("subject-1", saved.Subject);
    }

    [Fact]
    public async Task CompleteAsync_SetsUserAndSession()
    {
        var state = MakeState("state-1");
        _mockDb.Setup(d => d.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(state, JsonOptions));

        AuthStackState? saved = null;
        SetupStringSet((_, v, _, _, _) =>
            saved = JsonSerializer.Deserialize<AuthStackState>(v.ToString(), JsonOptions));

        await _sut.CompleteAsync("state-1", "user-1", "session-1");

        Assert.Equal("user-1", saved!.UserId);
        Assert.Equal("session-1", saved.SessionId);
    }

    [Fact]
    public async Task MarkEmailRevealedAsync_UpdatesJson()
    {
        var state = MakeState("state-1");
        _mockDb.Setup(d => d.StringGetAsync(It.IsAny<RedisKey>(), It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisValue)JsonSerializer.Serialize(state, JsonOptions));

        AuthStackState? saved = null;
        SetupStringSet((_, v, _, _, _) =>
            saved = JsonSerializer.Deserialize<AuthStackState>(v.ToString(), JsonOptions));

        await _sut.MarkEmailRevealedAsync("state-1");

        Assert.True(saved!.IsEmailRevealed);
    }
}
