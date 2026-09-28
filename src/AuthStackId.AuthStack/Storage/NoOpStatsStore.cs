namespace AuthStackId.AuthStack.Storage;

/// <summary>Default <see cref="IAuthStackStatsStore"/> — registered by AddAuthStack so every sign-in
/// path can call into the interface unconditionally, and overridden by AddDynamoStores /
/// AddInMemoryStores / AddAllStoresEfCore with a real store. A deployment that upgrades AuthStack
/// without provisioning a stats table, or that ships a fully custom store implementing only the four
/// core interfaces, keeps working exactly as before: counters are silently discarded rather than
/// required.</summary>
internal sealed class NoOpStatsStore : IAuthStackStatsStore
{
    private static readonly IReadOnlyDictionary<string, long> Empty = new Dictionary<string, long>();

    public Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task<StatsSnapshot> GetAsync(string period, CancellationToken ct = default) =>
        Task.FromResult(new StatsSnapshot(period, Empty));
}
