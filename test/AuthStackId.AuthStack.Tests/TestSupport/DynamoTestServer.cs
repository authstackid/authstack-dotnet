using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.Runtime;
using AuthStackId.AuthStack.Storage.Dynamo;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A table the stores expect, as the demo's table setup makes it: a string hash key, and
/// optionally a <c>userId-index</c> on <c>userId</c>.</summary>
internal readonly record struct DynamoTestTable(string Name, string HashKey, bool HasUserIdIndex = false)
{
    public static DynamoTestTable PasskeyChallenges { get; } = new("authstack-passkey-challenges", "challengeId");
    public static DynamoTestTable PasskeyEmailCodes { get; } = new("authstack-passkey-email-codes", "email");
    public static DynamoTestTable PasskeyCredentials { get; } = new("authstack-passkey-credentials", "credentialId", HasUserIdIndex: true);
    public static DynamoTestTable States { get; } = new("authstack-states", "stateToken");
    public static DynamoTestTable Users { get; } = new("authstack-users", "userId");
    public static DynamoTestTable Sessions { get; } = new("authstack-sessions", "sessionId", HasUserIdIndex: true);
}

/// <summary>A connection to the real DynamoDB Local of <see cref="StoreServers"/>, with tables of its
/// own under a unique prefix, so a test never touches another test's tables or the ones a developer
/// keeps in the same instance. Disposing deletes the tables it made.</summary>
internal sealed class DynamoTestServer : IAsyncDisposable
{
    private readonly List<string> _tables = [];

    private DynamoTestServer(IAmazonDynamoDB client)
    {
        Client = client;
        TablePrefix = $"test-{Guid.NewGuid():N}-";
        Db = new DynamoAuthDb(client, Options.Create(new DynamoOptions { TablePrefix = TablePrefix }));
    }

    public IAmazonDynamoDB Client { get; }

    public string TablePrefix { get; }

    internal DynamoAuthDb Db { get; }

    /// <summary>Skips the test when no DynamoDB Local is configured (see <see cref="StoreServers"/>).</summary>
    public static async Task<DynamoTestServer> CreateAsync(params DynamoTestTable[] tables)
    {
        var client = new AmazonDynamoDBClient(
            new BasicAWSCredentials("local", "local"),
            new AmazonDynamoDBConfig { ServiceURL = StoreServers.DynamoDb });
        var server = new DynamoTestServer(client);
        foreach (var table in tables)
            await server.CreateTableAsync(table);
        return server;
    }

    public string TableName(DynamoTestTable table) => TablePrefix + table.Name;

    private async Task CreateTableAsync(DynamoTestTable table)
    {
        var attributes = new List<AttributeDefinition> { new(table.HashKey, ScalarAttributeType.S) };
        var indexes = new List<GlobalSecondaryIndex>();
        if (table.HasUserIdIndex)
        {
            attributes.Add(new AttributeDefinition("userId", ScalarAttributeType.S));
            indexes.Add(new GlobalSecondaryIndex
            {
                IndexName = "userId-index",
                KeySchema = [new KeySchemaElement("userId", KeyType.HASH)],
                Projection = new Projection { ProjectionType = ProjectionType.ALL },
            });
        }

        await Client.CreateTableAsync(new CreateTableRequest
        {
            TableName = TableName(table),
            AttributeDefinitions = attributes,
            KeySchema = [new KeySchemaElement(table.HashKey, KeyType.HASH)],
            BillingMode = BillingMode.PAY_PER_REQUEST,
            GlobalSecondaryIndexes = indexes.Count > 0 ? indexes : null,
        });
        _tables.Add(TableName(table));
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var table in _tables)
            await Client.DeleteTableAsync(table);
        Client.Dispose();
    }
}
