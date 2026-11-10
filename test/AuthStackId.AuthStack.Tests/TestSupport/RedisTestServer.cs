using AuthStackId.AuthStack.Storage.Redis;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A connection to the real Redis of <see cref="StoreServers"/>, with a key prefix of its
/// own, so tests never see each other's keys. Disposing deletes every key under the prefix.</summary>
internal sealed class RedisTestServer : IAsyncDisposable
{
    private static readonly Lazy<Task<ConnectionMultiplexer>> Shared =
        new(() => ConnectionMultiplexer.ConnectAsync(StoreServers.Redis));

    private RedisTestServer(IConnectionMultiplexer mux)
    {
        Mux = mux;
        KeyPrefix = $"test-{Guid.NewGuid():N}:";
    }

    public IConnectionMultiplexer Mux { get; }

    public string KeyPrefix { get; }

    public IDatabase Database => Mux.GetDatabase();

    public IOptions<RedisOptions> Options(TimeSpan? rotationTombstoneTtl = null) =>
        Microsoft.Extensions.Options.Options.Create(new RedisOptions
        {
            KeyPrefix = KeyPrefix,
            RotationTombstoneTtl = rotationTombstoneTtl ?? new RedisOptions().RotationTombstoneTtl,
        });

    /// <summary>Skips the test when no Redis is configured (see <see cref="StoreServers"/>).</summary>
    public static async Task<RedisTestServer> ConnectAsync() => new(await Shared.Value);

    /// <summary>Every key under this server's prefix.</summary>
    public async Task<List<RedisKey>> KeysAsync(string pattern = "*")
    {
        var keys = new List<RedisKey>();
        foreach (var server in Mux.GetServers())
            await foreach (var key in server.KeysAsync(pattern: KeyPrefix + pattern))
                keys.Add(key);
        return keys;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var key in await KeysAsync())
            await Database.KeyDeleteAsync(key);
    }
}
