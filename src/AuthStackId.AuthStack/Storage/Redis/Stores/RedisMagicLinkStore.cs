using System.Text.Json;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

internal class RedisMagicLinkStore(
    IConnectionMultiplexer mux,
    IOptions<RedisOptions> options) : IAuthStackMagicLinkStore
{
    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _prefix = options.Value.KeyPrefix;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private string MagicLinkKey(string tokenHash) => $"{_prefix}magiclink:{tokenHash}";

    public async Task StoreAsync(MagicLinkToken token)
    {
        var expiresAt = DateTimeOffset.Parse(token.ExpiresAt);
        var ttl = expiresAt - DateTimeOffset.UtcNow;
        if (ttl <= TimeSpan.Zero) return;
        await _db.StringSetAsync(
            MagicLinkKey(token.TokenHash),
            JsonSerializer.Serialize(token, JsonOptions),
            ttl);
    }

    public async Task<MagicLinkToken?> ConsumeAsync(string tokenHash)
    {
        // GETDEL atomically retrieves and deletes — only the first caller gets the value.
        // Requires Redis 6.2+.
        var value = await _db.StringGetDeleteAsync(MagicLinkKey(tokenHash));
        if (value.IsNullOrEmpty) return null;
        var token = JsonSerializer.Deserialize<MagicLinkToken>(value.ToString(), JsonOptions);
        if (token is null) return null;
        // In-value expiry check guards against Redis TTL lag.
        return DateTimeOffset.Parse(token.ExpiresAt) > DateTimeOffset.UtcNow ? token : null;
    }
}
