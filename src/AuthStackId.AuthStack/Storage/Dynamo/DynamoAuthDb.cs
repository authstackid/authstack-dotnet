using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.DataModel;
using Amazon.DynamoDBv2.DocumentModel;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.Dynamo;

/// <summary>Thin wrapper around DynamoDBContext scoped to auth tables, with prefix applied.</summary>
internal class DynamoAuthDb
{
    internal readonly DynamoDBContext Context;
    internal readonly IAmazonDynamoDB RawClient;
    internal readonly string TablePrefix;

    public DynamoAuthDb(IAmazonDynamoDB client, IOptions<DynamoOptions> options)
    {
        RawClient = client;
        TablePrefix = options.Value.TablePrefix;

        // DynamoDBContextBuilder is the recommended API in newer SDK versions but
        // its availability varies across 3.7.x patches. Suppress the deprecation
        // warning — this is intentional until the library targets a fixed SDK version.
#pragma warning disable CS0618
        Context = new DynamoDBContext(client, new DynamoDBContextConfig
        {
            TableNamePrefix = TablePrefix
        });
#pragma warning restore CS0618
    }

    /// <summary>Reads one item by its key, consistently: a read an instant after a write to the same
    /// item, such as a state completed right after it was created, sees the write. An eventually
    /// consistent read may not, and a sign-in then fails on a row that exists. Costs twice the read
    /// capacity, on items of a few hundred bytes.</summary>
    public async Task<T?> GetAsync<T>(string hashKey)
    {
        var result = await Context.LoadAsync<T>(hashKey, new DynamoDBOperationConfig { ConsistentRead = true });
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
