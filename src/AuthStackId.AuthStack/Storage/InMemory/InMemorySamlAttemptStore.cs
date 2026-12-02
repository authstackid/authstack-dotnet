using System.Collections.Concurrent;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemorySamlAttemptStore : IAuthStackSamlAttemptStore
{
    private readonly ConcurrentDictionary<string, Ring> _rings = new(StringComparer.Ordinal);

    public Task<int> NextSlotAsync(string provider, CancellationToken ct = default)
    {
        var ring = RingOf(provider);
        var counter = Interlocked.Increment(ref ring.Counter) - 1;
        return Task.FromResult(SamlAttemptRing.SlotOf(counter));
    }

    public Task WriteAsync(int slot, SamlAttempt attempt, CancellationToken ct = default)
    {
        var ring = RingOf(attempt.Provider);
        lock (ring) { ring.Slots[slot] = attempt; }
        return Task.CompletedTask;
    }

    public Task<bool> AnswerAsync(
        string provider, int slot, string attemptId, SamlAnswer answer, CancellationToken ct = default)
    {
        var ring = RingOf(provider);
        lock (ring)
        {
            if (ring.Slots[slot] is not { Answer: null } attempt || attempt.Id != attemptId)
                return Task.FromResult(false);
            ring.Slots[slot] = attempt with { Answer = answer };
            return Task.FromResult(true);
        }
    }

    public Task<SamlAttempt?> GetAsync(string provider, int slot, CancellationToken ct = default)
    {
        if (!_rings.TryGetValue(provider, out var ring))
            return Task.FromResult<SamlAttempt?>(null);
        lock (ring) { return Task.FromResult(ring.Slots[slot]); }
    }

    public Task<IReadOnlyList<SamlAttempt>> ListAsync(string provider, CancellationToken ct = default)
    {
        if (!_rings.TryGetValue(provider, out var ring))
            return Task.FromResult<IReadOnlyList<SamlAttempt>>([]);
        lock (ring)
        {
            IReadOnlyList<SamlAttempt> attempts = ring.Slots.OfType<SamlAttempt>().ToList();
            return Task.FromResult(attempts);
        }
    }

    public Task DeleteAsync(string provider, CancellationToken ct = default)
    {
        _rings.TryRemove(provider, out _);
        return Task.CompletedTask;
    }

    private Ring RingOf(string provider) => _rings.GetOrAdd(provider, static _ => new Ring());

    private sealed class Ring
    {
        public long Counter;
        public readonly SamlAttempt?[] Slots = new SamlAttempt?[SamlAttemptRing.Size];
    }
}
