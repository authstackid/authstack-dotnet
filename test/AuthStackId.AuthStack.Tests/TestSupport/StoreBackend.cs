using System.Text.Json.Nodes;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using AuthStackId.AuthStack.Tests.Storage.EfCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>The backends the session and state stores come in.</summary>
public enum StoreKind
{
    InMemory,
    EfCoreSqlite,
    EfCorePostgreSql,
    EfCoreSqlServer,
    Redis,
    DynamoDb,
}

/// <summary>The session store and the state store of one backend, ready to use. Redis, DynamoDB Local,
/// PostgreSQL and SQL Server are the real servers of <see cref="StoreServers"/>, with a prefix or a
/// database of their own, and a test that needs one skips when its server is not configured. Disposing
/// removes what the test made.</summary>
internal sealed class StoreBackend : IAsyncDisposable
{
    private static readonly IOptions<AuthStackOptions> AuthOptions =
        Options.Create(new AuthStackOptions { SessionIdleMinutes = 43200 });

    private readonly Func<string, Task> _expireState;
    private readonly Func<ValueTask> _dispose;

    private StoreBackend(
        IAuthStackSessionStore sessions, IAuthStackStateStore states, Func<string, Task> expireState, Func<ValueTask> dispose)
    {
        Sessions = sessions;
        States = states;
        _expireState = expireState;
        _dispose = dispose;
    }

    public IAuthStackSessionStore Sessions { get; }

    public IAuthStackStateStore States { get; }

    /// <summary>Moves a state's expiry into the past, as the passing of its 10 minutes would.</summary>
    /// <param name="storedKey">The key as the store keeps it: its kind's prefix (<see cref="StateKeys"/>)
    /// and the key the caller named. The in-memory store's clock moves on instead, which expires every
    /// state it holds.</param>
    public Task ExpireStateAsync(string storedKey) => _expireState(storedKey);

    public static Task<StoreBackend> CreateAsync(StoreKind kind) => kind switch
    {
        StoreKind.InMemory => Task.FromResult(CreateInMemory()),
        StoreKind.EfCoreSqlite => Task.FromResult(CreateEfCore(EfCoreDatabase.Sqlite)),
        StoreKind.EfCorePostgreSql => Task.FromResult(CreateEfCore(EfCoreDatabase.PostgreSql)),
        StoreKind.EfCoreSqlServer => Task.FromResult(CreateEfCore(EfCoreDatabase.SqlServer)),
        StoreKind.Redis => CreateRedisAsync(),
        StoreKind.DynamoDb => CreateDynamoAsync(),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Not a store backend."),
    };

    public ValueTask DisposeAsync() => _dispose();

    private static StoreBackend CreateInMemory()
    {
        var clock = new TestTimeProvider();

        Task ExpireAsync(string storedKey)
        {
            clock.Advance(TimeSpan.FromMinutes(11));
            return Task.CompletedTask;
        }

        return new StoreBackend(
            new InMemorySessionStore(AuthOptions), new InMemoryStateStore(clock), ExpireAsync, () => ValueTask.CompletedTask);
    }

    private static StoreBackend CreateEfCore(EfCoreDatabase database)
    {
        // A connection per context, as in production: these tests send requests at the same moment,
        // which one shared connection cannot take.
        var db = EfCoreTestDb.CreateForConcurrency(database);
        var factory = db.Factory;

        async Task ExpireAsync(string storedKey)
        {
            var past = DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds();
            await using var context = factory.CreateDbContext();
            await context.States
                .Where(s => s.StateToken == storedKey)
                .ExecuteUpdateAsync(s => s.SetProperty(e => e.ExpiresAt, past));
        }

        return new StoreBackend(
            new EfCoreSessionStore(factory, AuthOptions, Options.Create(new EfCoreOptions())),
            new EfCoreStateStore(factory),
            ExpireAsync,
            () =>
            {
                db.Dispose();
                return ValueTask.CompletedTask;
            });
    }

    private static async Task<StoreBackend> CreateRedisAsync()
    {
        var server = await RedisTestServer.ConnectAsync();

        async Task ExpireAsync(string storedKey)
        {
            var key = $"{server.KeyPrefix}state:{SecretKey.Of(storedKey)}";
            var state = JsonNode.Parse((await server.Database.StringGetAsync(key)).ToString())!;
            state["expiresAt"] = DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O");
            // Kept for a while longer than the state itself, so it is the store's own expiry check that refuses it.
            await server.Database.StringSetAsync(key, state.ToJsonString(), TimeSpan.FromMinutes(5));
        }

        return new StoreBackend(
            new RedisSessionStore(server.Mux, server.Options(), AuthOptions),
            new RedisStateStore(server.Mux, server.Options()),
            ExpireAsync,
            server.DisposeAsync);
    }

    private static async Task<StoreBackend> CreateDynamoAsync()
    {
        var server = await DynamoTestServer.CreateAsync(DynamoTestTable.States, DynamoTestTable.Sessions);

        async Task ExpireAsync(string storedKey)
        {
            var past = DateTimeOffset.UtcNow.AddMinutes(-1);
            await server.Client.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = server.TableName(DynamoTestTable.States),
                Key = new Dictionary<string, AttributeValue> { ["stateToken"] = new() { S = storedKey } },
                UpdateExpression = "SET expiresAt = :past, #ttl = :ttl",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#ttl"] = "ttl" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":past"] = new() { S = past.ToString("O") },
                    [":ttl"] = new() { N = past.ToUnixTimeSeconds().ToString() },
                },
            });
        }

        return new StoreBackend(
            new DynamoSessionStore(server.Db, AuthOptions),
            new DynamoStateStore(server.Db),
            ExpireAsync,
            server.DisposeAsync);
    }
}
