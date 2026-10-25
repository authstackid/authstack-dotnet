using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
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

    // Counts a send and starts the window with the first one, as one step: the key's TTL is the
    // window, so a window that has run out is gone. KEYS[1] send key. ARGV: max sends, window (s).
    // Returns 1 when counted, 0 when the window is at its limit.
    private const string CountSendScript = @"
local sends = tonumber(redis.call('GET', KEYS[1]) or '0')
if sends >= tonumber(ARGV[1]) then return 0 end
if redis.call('INCR', KEYS[1]) == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
return 1";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private string MagicLinkKey(string tokenHash) => $"{_prefix}magiclink:{tokenHash}";
    private string SendKey(string email) => $"{_prefix}magiclink_sends:{email}";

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

    public async Task<bool> TryCountSendAsync(string email, SendLimitOptions limit)
    {
        var result = await _db.ScriptEvaluateAsync(
            CountSendScript,
            [SendKey(email)],
            [limit.MaxSends, (long)Math.Ceiling(limit.Window.TotalSeconds)]);
        return (int)result == 1;
    }
}
