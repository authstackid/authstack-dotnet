namespace AuthStackId.AuthStack.Storage;

/// <summary>Optional: only a store whose "newest first" listing depends on an attribute not every
/// existing row has needs this — today, only DynamoDB's created-index GSI, whose hash key (kind) users
/// saved before the field existed never had. Implemented by <c>DynamoUserStore</c>; EF Core and
/// InMemory have no such gap, so they do not implement it. Resolved as optional by the one-time setup
/// job — absent means "nothing to reindex for this backend", not a misconfiguration.</summary>
public interface IAuthStackUserReindex
{
    /// <summary>Finds every user row missing the index attribute and writes it. Idempotent: a second
    /// run finds nothing left to fix and returns 0. Returns the number of rows fixed.</summary>
    Task<int> ReindexMissingAsync(CancellationToken ct = default);

    /// <summary>
    /// True as soon as one user row missing the index attribute is found — cheaper than
    /// <see cref="ReindexMissingAsync"/> when the caller only needs a yes/no answer, such as deciding
    /// whether to show the one-time setup prompt. Reads the base table, never the GSI those rows are
    /// missing from, so it stays accurate even when every user is affected — the case
    /// <c>ListNewestFirstAsync</c>-based detection cannot see, since that query depends on the very
    /// index being checked for.
    /// </summary>
    Task<bool> HasUnindexedUsersAsync(CancellationToken ct = default);
}
