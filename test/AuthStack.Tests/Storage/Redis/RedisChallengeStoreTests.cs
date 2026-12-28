using AuthStack.Storage;
using AuthStack.Storage.Redis.Stores;
using AuthStack.Tests.TestSupport;

namespace AuthStack.Tests.Storage.Redis;

/// <summary>The challenge store contract against a real Redis, so the Lua scripts run.</summary>
public class RedisChallengeStoreTests : ChallengeStoreContract, IAsyncLifetime
{
    private RedisTestServer? _server;
    private RedisChallengeStore? _challenges;

    protected override IAuthStackChallengeStore Challenges => _challenges!;

    public async Task InitializeAsync()
    {
        _server = await RedisTestServer.ConnectAsync();
        _challenges = new RedisChallengeStore(_server.Mux, _server.Options());
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }
}
