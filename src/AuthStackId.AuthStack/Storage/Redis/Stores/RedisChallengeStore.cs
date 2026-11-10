using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

internal class RedisChallengeStore(
    IConnectionMultiplexer mux,
    IOptions<RedisOptions> options) : IAuthStackChallengeStore
{
    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _prefix = options.Value.KeyPrefix;

    // Each email-code operation reads, decides and writes as one step, so each is a Lua script.
    // The code is kept as a hash with its send window, and the code's expiry is a field of its own.
    // The key lives until the later of the code's expiry and the window's end: the window is what
    // limits the sends, so it must outlast every code sent in it. The consume script checks the
    // code's expiry itself, since the key can outlive the code.

    // KEYS[1] code key. ARGV: codeHash, now (epoch s), window floor (epoch s), max sends,
    // code expiry (epoch s), window length (s).
    // Returns 1 when stored, 0 when the window is at its limit.
    private const string PutCodeScript = @"
local sends = tonumber(redis.call('HGET', KEYS[1], 'sends') or '0')
local windowStartsAt = tonumber(redis.call('HGET', KEYS[1], 'windowStartsAt') or '0')
if windowStartsAt > tonumber(ARGV[3]) then
  if sends >= tonumber(ARGV[4]) then return 0 end
  sends = sends + 1
else
  sends = 1
  windowStartsAt = tonumber(ARGV[2])
end
redis.call('HSET', KEYS[1], 'codeHash', ARGV[1], 'attempts', 0, 'sends', sends, 'windowStartsAt', windowStartsAt, 'codeExpiresAt', ARGV[5])
redis.call('EXPIRE', KEYS[1], math.max(tonumber(ARGV[5]), windowStartsAt + tonumber(ARGV[6])) - tonumber(ARGV[2]))
return 1";

    // KEYS[1] code key. ARGV: codeHash, max attempts, now (epoch s).
    // Returns 1 when consumed, 0 otherwise.
    private const string ConsumeCodeScript = @"
local stored = redis.call('HGET', KEYS[1], 'codeHash')
if not stored then return 0 end
if tonumber(redis.call('HGET', KEYS[1], 'codeExpiresAt') or '0') < tonumber(ARGV[3]) then return 0 end
local attempts = tonumber(redis.call('HGET', KEYS[1], 'attempts') or '0')
if stored == ARGV[1] and attempts < tonumber(ARGV[2]) then
  redis.call('DEL', KEYS[1])
  return 1
end
redis.call('HINCRBY', KEYS[1], 'attempts', 1)
return 0";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private string ChallengeKey(string challengeId) => $"{_prefix}passkey_challenge:{challengeId}";
    private string CodeKey(string email) => $"{_prefix}passkey_email_code:{email}";

    public async Task CreateAsync(PasskeyChallenge challenge)
    {
        var ttl = DateTimeOffset.Parse(challenge.ExpiresAt) - DateTimeOffset.UtcNow;
        if (ttl <= TimeSpan.Zero) return;
        await _db.StringSetAsync(
            ChallengeKey(challenge.ChallengeId),
            JsonSerializer.Serialize(challenge, JsonOptions),
            ttl);
    }

    public async Task<PasskeyChallenge?> ConsumeAsync(string challengeId)
    {
        // GETDEL atomically retrieves and deletes — only the first caller gets the value.
        var value = await _db.StringGetDeleteAsync(ChallengeKey(challengeId));
        if (value.IsNullOrEmpty) return null;
        var challenge = JsonSerializer.Deserialize<PasskeyChallenge>(value.ToString(), JsonOptions);
        if (challenge is null) return null;
        // In-value expiry check guards against Redis TTL lag.
        return DateTimeOffset.Parse(challenge.ExpiresAt) > DateTimeOffset.UtcNow ? challenge : null;
    }

    public async Task<bool> PutEmailCodeAsync(string email, string codeHash, DateTimeOffset expiresAt, SendLimitOptions limit)
    {
        var now = DateTimeOffset.UtcNow;
        if (expiresAt <= now) return false;

        var result = await _db.ScriptEvaluateAsync(
            PutCodeScript,
            [CodeKey(email)],
            [
                codeHash,
                now.ToUnixTimeSeconds(),
                now.Subtract(limit.Window).ToUnixTimeSeconds(),
                limit.MaxSends,
                expiresAt.ToUnixTimeSeconds(),
                (long)limit.Window.TotalSeconds,
            ]);
        return (int)result == 1;
    }

    public async Task<bool> ConsumeEmailCodeAsync(string email, string codeHash)
    {
        var result = await _db.ScriptEvaluateAsync(
            ConsumeCodeScript,
            [CodeKey(email)],
            [codeHash, PasskeyEmailCodeLimits.MaxAttempts, DateTimeOffset.UtcNow.ToUnixTimeSeconds()]);
        return (int)result == 1;
    }
}
