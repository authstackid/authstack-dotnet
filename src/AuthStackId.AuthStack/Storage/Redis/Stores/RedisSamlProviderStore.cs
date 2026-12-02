using System.Globalization;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

/// <summary>Every provider is in one hash, <c>{prefix}saml_providers</c>, with two fields each:
/// <c>{id}</c> holds its JSON and <c>{id}:version</c> its version, which the scripts compare. Ids are
/// slugs, so a field with a colon is never an id. No expiry: the providers are kept for good, so the Redis
/// that holds them must persist its data.</summary>
internal class RedisSamlProviderStore(IConnectionMultiplexer mux, IOptions<RedisOptions> options) : IAuthStackSamlProviderStore
{
    private const string VersionSuffix = ":version";

    // KEYS[1] the hash; ARGV id, JSON.
    private const string CreateScript = """
        if redis.call('HEXISTS', KEYS[1], ARGV[1] .. ':version') == 1 then return 0 end
        redis.call('HSET', KEYS[1], ARGV[1], ARGV[2], ARGV[1] .. ':version', '1')
        return 1
        """;

    // KEYS[1] the hash; ARGV id, the version the change was made on, the next version, JSON.
    private const string UpdateScript = """
        if redis.call('HGET', KEYS[1], ARGV[1] .. ':version') ~= ARGV[2] then return 0 end
        redis.call('HSET', KEYS[1], ARGV[1], ARGV[4], ARGV[1] .. ':version', ARGV[3])
        return 1
        """;

    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _key = $"{options.Value.KeyPrefix}saml_providers";

    public async Task<StoredSamlProvider?> GetAsync(string id, CancellationToken ct = default) =>
        StoredSamlProviderJson.Read(await _db.HashGetAsync(_key, id));

    public async Task<IReadOnlyList<StoredSamlProvider>> ListAsync(CancellationToken ct = default)
    {
        var entries = await _db.HashGetAllAsync(_key);
        return entries
            .Where(entry => !entry.Name.ToString().Contains(':'))
            .Select(entry => StoredSamlProviderJson.Read(entry.Value))
            .OfType<StoredSamlProvider>()
            .ToList();
    }

    public async Task<StoredSamlProvider?> CreateAsync(StoredSamlProvider provider, CancellationToken ct = default)
    {
        var stored = provider with { Version = 1 };
        var created = await _db.ScriptEvaluateAsync(CreateScript, [_key], [provider.Id, StoredSamlProviderJson.Write(stored)]);
        return (int)created == 1 ? stored : null;
    }

    public async Task<StoredSamlProvider?> UpdateAsync(StoredSamlProvider changed, CancellationToken ct = default)
    {
        var stored = changed with { Version = changed.Version + 1 };
        var updated = await _db.ScriptEvaluateAsync(
            UpdateScript,
            [_key],
            [changed.Id, Number(changed.Version), Number(stored.Version), StoredSamlProviderJson.Write(stored)]);
        return (int)updated == 1 ? stored : null;
    }

    public async Task<bool> DeleteAsync(string id, CancellationToken ct = default) =>
        await _db.HashDeleteAsync(_key, [id, id + VersionSuffix]) > 0;

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
}
