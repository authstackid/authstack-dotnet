using System.Globalization;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

/// <summary>A provider's ring is one hash, <c>{prefix}saml_attempts:{provider}</c>, with three fields per
/// slot: <c>{slot}</c> holds the attempt's JSON, <c>{slot}:id</c> its id, and <c>{slot}:answered</c> is
/// there once it has an answer. The counter is <c>{prefix}saml_attempts_next:{provider}</c>. Neither
/// expires: the ring never grows past its size.</summary>
internal class RedisSamlAttemptStore(IConnectionMultiplexer mux, IOptions<RedisOptions> options) : IAuthStackSamlAttemptStore
{
    // KEYS[1] the ring; ARGV slot, id, JSON, answered ("1" or "0").
    private const string WriteScript = """
        redis.call('HSET', KEYS[1], ARGV[1], ARGV[3], ARGV[1] .. ':id', ARGV[2])
        if ARGV[4] == '1' then
            redis.call('HSET', KEYS[1], ARGV[1] .. ':answered', '1')
        else
            redis.call('HDEL', KEYS[1], ARGV[1] .. ':answered')
        end
        return 1
        """;

    // KEYS[1] the ring; ARGV slot, id, the attempt's JSON with its answer.
    private const string AnswerScript = """
        if redis.call('HGET', KEYS[1], ARGV[1] .. ':id') ~= ARGV[2] then return 0 end
        if redis.call('HEXISTS', KEYS[1], ARGV[1] .. ':answered') == 1 then return 0 end
        redis.call('HSET', KEYS[1], ARGV[1], ARGV[3], ARGV[1] .. ':answered', '1')
        return 1
        """;

    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _prefix = options.Value.KeyPrefix;

    public async Task<int> NextSlotAsync(string provider, CancellationToken ct = default)
    {
        var counter = await _db.StringIncrementAsync(CounterKey(provider));
        return SamlAttemptRing.SlotOf(counter - 1);
    }

    public Task WriteAsync(int slot, SamlAttempt attempt, CancellationToken ct = default) =>
        _db.ScriptEvaluateAsync(
            WriteScript,
            [RingKey(attempt.Provider)],
            [Field(slot), attempt.Id, SamlAttemptJson.Write(attempt), attempt.Answer is null ? "0" : "1"]);

    public async Task<bool> AnswerAsync(
        string provider, int slot, string attemptId, SamlAnswer answer, CancellationToken ct = default)
    {
        // The JSON is read first and written whole: a script can't rebuild it, and the script's own check
        // of the id and the answer keeps a write that raced this one from being overwritten.
        if (await GetAsync(provider, slot, ct) is not { Answer: null } attempt || attempt.Id != attemptId)
            return false;
        var result = await _db.ScriptEvaluateAsync(
            AnswerScript,
            [RingKey(provider)],
            [Field(slot), attemptId, SamlAttemptJson.Write(attempt with { Answer = answer })]);
        return (int)result == 1;
    }

    public async Task<SamlAttempt?> GetAsync(string provider, int slot, CancellationToken ct = default) =>
        SamlAttemptJson.Read(await _db.HashGetAsync(RingKey(provider), Field(slot)));

    public async Task<IReadOnlyList<SamlAttempt>> ListAsync(string provider, CancellationToken ct = default)
    {
        var fields = Enumerable.Range(0, SamlAttemptRing.Size).Select(slot => (RedisValue)Field(slot)).ToArray();
        var values = await _db.HashGetAsync(RingKey(provider), fields);
        return values.Select(value => SamlAttemptJson.Read(value)).OfType<SamlAttempt>().ToList();
    }

    public Task DeleteAsync(string provider, CancellationToken ct = default) =>
        _db.KeyDeleteAsync([RingKey(provider), CounterKey(provider)]);

    private string RingKey(string provider) => $"{_prefix}saml_attempts:{provider}";

    private string CounterKey(string provider) => $"{_prefix}saml_attempts_next:{provider}";

    private static string Field(int slot) => slot.ToString(CultureInfo.InvariantCulture);
}
