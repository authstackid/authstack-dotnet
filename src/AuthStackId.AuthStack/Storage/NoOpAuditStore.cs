namespace AuthStackId.AuthStack.Storage;

/// <summary>Default IAuthStackAuditStore — registered by AddAuthStack so every admin action path can
/// call into the interface unconditionally, overridden by AddDynamoStores / AddInMemoryStores /
/// AddAllStoresEfCore with a real store. Mirrors NoOpStatsStore: a deployment that upgrades without
/// provisioning an audit table keeps working exactly as before, entries silently discarded.</summary>
internal sealed class NoOpAuditStore : IAuthStackAuditStore
{
    private static readonly IReadOnlyList<AuditEntry> Empty = [];

    public Task RecordAsync(AuditEntry entry, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task<IReadOnlyList<AuditEntry>> GetForUserAsync(string userId, int limit = 50, CancellationToken ct = default) =>
        Task.FromResult(Empty);
}
