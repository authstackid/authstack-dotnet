using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.Runtime;
using AuthStackId.AuthStack.Storage.Dynamo;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A table the stores expect, as the demo's table setup makes it: a string hash key, optionally a
/// string range key, and optionally a <c>userId-index</c> on <c>userId</c>, an <c>email-index</c> on
/// <c>email</c>, or a <c>created-index</c> on <c>kind</c> and <c>createdAt</c>.</summary>
internal readonly record struct DynamoTestTable(
    string Name, string HashKey, bool HasUserIdIndex = false, bool HasEmailIndex = false, string? RangeKey = null,
    bool HasCreatedIndex = false)
{
    public static DynamoTestTable Audit { get; } = new("authstack-audit", "userId", RangeKey: "auditId");
    public static DynamoTestTable SamlAttempts { get; } = new("authstack-saml-attempts", "provider", RangeKey: "slot");
    public static DynamoTestTable SamlProviders { get; } = new("authstack-saml-providers", "id");
    public static DynamoTestTable PasskeyChallenges { get; } = new("authstack-passkey-challenges", "challengeId");
    public static DynamoTestTable PasskeyCredentials { get; } = new("authstack-passkey-credentials", "credentialId", HasUserIdIndex: true);
    public static DynamoTestTable States { get; } = new("authstack-states", "stateToken");
    public static DynamoTestTable Users { get; } = new("authstack-users", "userId", HasEmailIndex: true, HasCreatedIndex: true);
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
    public static Task<DynamoTestServer> CreateAsync(params DynamoTestTable[] tables) =>
        CreateAsync(Connect(), tables);

    /// <summary>As <see cref="CreateAsync(DynamoTestTable[])"/>, with a client that keeps the reads it
    /// makes, in <see cref="Reads"/>.</summary>
    public static async Task<DynamoTestServer> CreateRecordingAsync(params DynamoTestTable[] tables)
    {
        var recording = new RecordingDynamoClient(
            new BasicAWSCredentials("local", "local"),
            new AmazonDynamoDBConfig { ServiceURL = StoreServers.DynamoDb });
        var server = await CreateAsync(recording, tables);
        server.Reads = recording.Reads;
        return server;
    }

    /// <summary>The GetItem requests a recording server's client made, in order.</summary>
    public List<GetItemRequest> Reads { get; private set; } = [];

    private static AmazonDynamoDBClient Connect() =>
        new(new BasicAWSCredentials("local", "local"), new AmazonDynamoDBConfig { ServiceURL = StoreServers.DynamoDb });

    private static async Task<DynamoTestServer> CreateAsync(IAmazonDynamoDB client, DynamoTestTable[] tables)
    {
        var server = new DynamoTestServer(client);
        foreach (var table in tables)
            await server.CreateTableAsync(table);
        return server;
    }

    public string TableName(DynamoTestTable table) => TablePrefix + table.Name;

    private async Task CreateTableAsync(DynamoTestTable table)
    {
        var attributes = new List<AttributeDefinition> { new(table.HashKey, ScalarAttributeType.S) };
        var keys = new List<KeySchemaElement> { new(table.HashKey, KeyType.HASH) };
        if (table.RangeKey is { } rangeKey)
        {
            attributes.Add(new AttributeDefinition(rangeKey, ScalarAttributeType.S));
            keys.Add(new KeySchemaElement(rangeKey, KeyType.RANGE));
        }
        var indexes = new List<GlobalSecondaryIndex>();
        if (table.HasEmailIndex)
        {
            attributes.Add(new AttributeDefinition("email", ScalarAttributeType.S));
            indexes.Add(new GlobalSecondaryIndex
            {
                IndexName = "email-index",
                KeySchema = [new KeySchemaElement("email", KeyType.HASH)],
                Projection = new Projection { ProjectionType = ProjectionType.ALL },
            });
        }
        if (table.HasCreatedIndex)
        {
            attributes.Add(new AttributeDefinition("kind", ScalarAttributeType.S));
            attributes.Add(new AttributeDefinition("createdAt", ScalarAttributeType.S));
            indexes.Add(new GlobalSecondaryIndex
            {
                IndexName = "created-index",
                KeySchema = [new KeySchemaElement("kind", KeyType.HASH), new KeySchemaElement("createdAt", KeyType.RANGE)],
                Projection = new Projection { ProjectionType = ProjectionType.ALL },
            });
        }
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
            KeySchema = keys,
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

/// <summary>A client that keeps every GetItem request it makes, for a test that checks how the stores read.</summary>
internal sealed class RecordingDynamoClient(AWSCredentials credentials, AmazonDynamoDBConfig config)
    : AmazonDynamoDBClient(credentials, config)
{
    public List<GetItemRequest> Reads { get; } = [];

    public override Task<GetItemResponse> GetItemAsync(GetItemRequest request, CancellationToken cancellationToken = default)
    {
        Reads.Add(request);
        return base.GetItemAsync(request, cancellationToken);
    }
}
