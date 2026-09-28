namespace AuthStackId.AuthStack.Storage;

/// <summary>Optional: only a store whose "newest first" listing depends on an attribute not every
/// existing row has needs this — today, only DynamoDB's created-index GSI, whose hash key (kind) users
/// saved before phase 3 never had. Implemented by <c>DynamoUserStore</c>; EF Core and InMemory have no
/// such gap, so they do not implement it. Resolved as optional by the one-time setup job — absent means
/// "nothing to reindex for this backend", not a misconfiguration.</summary>
public interface IAuthStackUserReindex
{
    /// <summary>Finds every user row missing the index attribute and writes it. Idempotent: a second
    /// run finds nothing left to fix and returns 0. Returns the number of rows fixed.</summary>
    Task<int> ReindexMissingAsync(CancellationToken ct = default);
}
