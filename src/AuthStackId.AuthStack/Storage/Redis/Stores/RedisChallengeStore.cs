using System.Text.Json;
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

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private string ChallengeKey(string challengeId) => $"{_prefix}passkey_challenge:{challengeId}";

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
}
