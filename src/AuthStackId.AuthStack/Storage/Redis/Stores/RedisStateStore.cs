using System.Text.Json;
using System.Text.Json.Serialization;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

internal class RedisStateStore(
    IConnectionMultiplexer mux,
    IOptions<RedisOptions> options) : IAuthStackStateStore
{
    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _prefix = options.Value.KeyPrefix;

    private const int StateTtlMinutes = 10;
    // 5 minutes matches the JWT lifetime constant used in InMemoryStateStore.
    private const int JtiTtlSeconds = 300;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        // Write EmailVerification as its name, matching how the other stores persist it. As an
        // ordinal, reordering the enum would silently change what an in-flight state means.
        Converters = { new JsonStringEnumConverter() }
    };

    // A state token is the nonce a browser redeems for a sign-in, so the key holds its hash (SecretKey).
    // The jti is no secret: it is a claim of the state JWT, and names nothing by itself.
    private string StateKey(string stateToken) => $"{_prefix}state:{SecretKey.Of(stateToken)}";
    private string JtiKey(string jti) => $"{_prefix}jti:{jti}";

    public async Task CreateAsync(string stateToken, string? codeVerifier = null)
    {
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(StateTtlMinutes);
        var state = new AuthStackState
        {
            StateToken = stateToken,
            CodeVerifier = codeVerifier,
            ExpiresAt = expiresAt.ToString("O"),
            Ttl = expiresAt.ToUnixTimeSeconds(),
            CreatedAt = now.ToString("O")
        };
        await _db.StringSetAsync(
            StateKey(stateToken),
            JsonSerializer.Serialize(state, JsonOptions),
            TimeSpan.FromMinutes(StateTtlMinutes));
    }

    public async Task<AuthStackState?> GetAsync(string stateToken)
    {
        var value = await _db.StringGetAsync(StateKey(stateToken));
        if (value.IsNullOrEmpty) return null;
        var state = JsonSerializer.Deserialize<AuthStackState>(value.ToString(), JsonOptions);
        if (state is null) return null;
        return DateTimeOffset.Parse(state.ExpiresAt) > DateTimeOffset.UtcNow ? state : null;
    }

    public async Task<AuthStackState?> ConsumeAsync(string stateToken)
    {
        // GETDEL reads and deletes in one command, so only the first caller gets the value.
        // Requires Redis 6.2+, as the magic link store does.
        var value = await _db.StringGetDeleteAsync(StateKey(stateToken));
        if (value.IsNullOrEmpty) return null;
        var state = JsonSerializer.Deserialize<AuthStackState>(value.ToString(), JsonOptions);
        // The in-value expiry check guards against Redis TTL lag, as in GetAsync.
        return state is not null && DateTimeOffset.Parse(state.ExpiresAt) > DateTimeOffset.UtcNow ? state : null;
    }

    public async Task PendAsync(string stateToken, string provider, AuthStackUserInfo info)
    {
        var (state, ttl) = await ReadWithTtl(stateToken);
        if (state is null || ttl <= TimeSpan.Zero) return;
        state.Email = info.Email;
        state.Name = info.Name;
        state.Provider = provider;
        state.Subject = info.Subject;
        state.VerifiedBy = info.VerifiedBy;
        await _db.StringSetAsync(StateKey(stateToken), JsonSerializer.Serialize(state, JsonOptions), ttl);
    }

    public async Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null)
    {
        var (state, ttl) = await ReadWithTtl(stateToken);
        if (state is null || ttl <= TimeSpan.Zero) return;
        state.UserId = userId;
        state.SessionId = sessionId;
        state.RedirectUrl = redirectUrl;
        await _db.StringSetAsync(StateKey(stateToken), JsonSerializer.Serialize(state, JsonOptions), ttl);
    }

    public Task DeleteAsync(string stateToken) =>
        _db.KeyDeleteAsync(StateKey(stateToken));

    public async Task MarkEmailRevealedAsync(string stateToken)
    {
        var (state, ttl) = await ReadWithTtl(stateToken);
        if (state is null || ttl <= TimeSpan.Zero) return;
        state.IsEmailRevealed = true;
        await _db.StringSetAsync(StateKey(stateToken), JsonSerializer.Serialize(state, JsonOptions), ttl);
    }

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        return await _db.StringSetAsync(
            JtiKey(jti), "1", TimeSpan.FromSeconds(JtiTtlSeconds), When.NotExists);
    }

    private async Task<(AuthStackState? state, TimeSpan ttl)> ReadWithTtl(string stateToken)
    {
        var value = await _db.StringGetAsync(StateKey(stateToken));
        if (value.IsNullOrEmpty) return (null, TimeSpan.Zero);
        var state = JsonSerializer.Deserialize<AuthStackState>(value.ToString(), JsonOptions);
        if (state is null) return (null, TimeSpan.Zero);
        var ttl = DateTimeOffset.Parse(state.ExpiresAt) - DateTimeOffset.UtcNow;
        return (state, ttl);
    }
}
