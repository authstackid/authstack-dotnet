using System.Collections.Concurrent;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemoryStatsStore : IAuthStackStatsStore
{
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, long>> _byPeriod = new();
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, byte>> _activeByPeriod = new();

    public Task IncrementAsync(IReadOnlyList<StatsCounterUpdate> updates, CancellationToken ct = default)
    {
        foreach (var update in updates)
        {
            var counters = _byPeriod.GetOrAdd(update.Period, static _ => new ConcurrentDictionary<string, long>());
            counters.AddOrUpdate(update.Counter, update.Amount, (_, current) => current + update.Amount);
        }
        return Task.CompletedTask;
    }

    public Task SetAsync(IReadOnlyList<StatsCounterUpdate> values, CancellationToken ct = default)
    {
        foreach (var value in values)
        {
            var counters = _byPeriod.GetOrAdd(value.Period, static _ => new ConcurrentDictionary<string, long>());
            counters[value.Counter] = value.Amount;
        }
        return Task.CompletedTask;
    }

    public Task RecordActiveUserAsync(IReadOnlyList<string> periods, string userId, CancellationToken ct = default)
    {
        foreach (var period in periods)
        {
            var activeUsers = _activeByPeriod.GetOrAdd(period, static _ => new ConcurrentDictionary<string, byte>());
            activeUsers.TryAdd(userId, 0);
        }
        return Task.CompletedTask;
    }

    public Task<StatsSnapshot> GetAsync(string period, CancellationToken ct = default)
    {
        var counters = _byPeriod.TryGetValue(period, out var found)
            ? new Dictionary<string, long>(found)
            : new Dictionary<string, long>();

        if (_activeByPeriod.TryGetValue(period, out var activeUsers) && activeUsers.Count > 0)
            counters["ActiveUsers"] = activeUsers.Count;

        return Task.FromResult(new StatsSnapshot(period, counters));
    }
}
