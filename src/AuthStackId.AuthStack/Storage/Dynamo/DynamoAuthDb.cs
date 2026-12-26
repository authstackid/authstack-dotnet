using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.DataModel;
using Amazon.DynamoDBv2.DocumentModel;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Thin wrapper around DynamoDBContext scoped to auth tables, with prefix applied.</summary>
internal class DynamoAuthDb
{
    internal readonly IDynamoDBContext Context;
    internal readonly IAmazonDynamoDB RawClient;
    internal readonly string TablePrefix;

    public DynamoAuthDb(IAmazonDynamoDB client, IOptions<DynamoOptions> options)
    {
        RawClient = client;
        TablePrefix = options.Value.TablePrefix;

        // The builder stops reading each table's keys and indexes with DescribeTable unless told to
        // and takes them from the entities' attributes alone, which name only some of the indexes
        // (UserEntity names neither key of email-index). So it keeps reading them.
        Context = new DynamoDBContextBuilder()
            .WithDynamoDBClient(() => client)
            .ConfigureContext(config =>
            {
                config.TableNamePrefix = TablePrefix;
                config.DisableFetchingTableMetadata = false;
            })
            .Build();
    }

    /// <summary>Reads one item by its key, consistently: a read an instant after a write to the same
    /// item, such as a state completed right after it was created, sees the write. An eventually
    /// consistent read may not, and a sign-in then fails on a row that exists. Costs twice the read
    /// capacity, on items of a few hundred bytes.</summary>
    public async Task<T?> GetAsync<T>(string hashKey)
    {
        var result = await Context.LoadAsync<T>(hashKey, new LoadConfig { ConsistentRead = true });
        return result;
    }

    public Task SaveAsync<T>(T item) =>
        Context.SaveAsync(item);

    public Task DeleteAsync<T>(string hashKey) =>
        Context.DeleteAsync<T>(hashKey);

    public async Task<List<T>> QueryIndexAsync<T>(string indexName, string keyName, string keyValue)
    {
        var config = new QueryOperationConfig
        {
            IndexName = indexName,
            Filter = new QueryFilter(keyName, QueryOperator.Equal, keyValue)
        };
        var search = Context.FromQueryAsync<T>(config);
        return await search.GetRemainingAsync();
    }

    /// <summary>One page of a GSI query, newest (highest sort key) first. PaginationToken is
    /// DynamoDB's own opaque cursor — round-tripped by the caller, never parsed.</summary>
    public async Task<(List<T> Items, string? NextCursor)> QueryPageDescendingAsync<T>(
        string indexName, string keyName, string keyValue, int pageSize, string? cursor)
    {
        var config = new QueryOperationConfig
        {
            IndexName = indexName,
            Filter = new QueryFilter(keyName, QueryOperator.Equal, keyValue),
            BackwardSearch = true,
            Limit = pageSize,
            PaginationToken = cursor,
        };
        var search = Context.FromQueryAsync<T>(config);
        var items = await search.GetNextSetAsync();
        return (items, search.IsDone ? null : search.PaginationToken);
    }
}
