namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemorySamlProviderStore : IAuthStackSamlProviderStore
{
    private readonly Dictionary<string, StoredSamlProvider> _providers = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    public Task<StoredSamlProvider?> GetAsync(string id, CancellationToken ct = default)
    {
        lock (_lock) { return Task.FromResult(_providers.GetValueOrDefault(id)); }
    }

    public Task<IReadOnlyList<StoredSamlProvider>> ListAsync(CancellationToken ct = default)
    {
        lock (_lock) { return Task.FromResult<IReadOnlyList<StoredSamlProvider>>(_providers.Values.ToList()); }
    }

    public Task<StoredSamlProvider?> CreateAsync(StoredSamlProvider provider, CancellationToken ct = default)
    {
        var stored = provider with { Version = 1 };
        lock (_lock)
        {
            return Task.FromResult(_providers.TryAdd(provider.Id, stored) ? stored : null);
        }
    }

    public Task<StoredSamlProvider?> UpdateAsync(StoredSamlProvider changed, CancellationToken ct = default)
    {
        lock (_lock)
        {
            if (!_providers.TryGetValue(changed.Id, out var current) || current.Version != changed.Version)
                return Task.FromResult<StoredSamlProvider?>(null);
            var stored = changed with { Version = changed.Version + 1 };
            _providers[changed.Id] = stored;
            return Task.FromResult<StoredSamlProvider?>(stored);
        }
    }

    public Task<bool> DeleteAsync(string id, CancellationToken ct = default)
    {
        lock (_lock) { return Task.FromResult(_providers.Remove(id)); }
    }
}
