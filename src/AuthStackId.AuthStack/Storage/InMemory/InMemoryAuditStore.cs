using System.Collections.Concurrent;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemoryAuditStore : IAuthStackAuditStore
{
    private readonly ConcurrentDictionary<string, List<AuditEntry>> _byUser = new();

    public Task RecordAsync(AuditEntry entry, CancellationToken ct = default)
    {
        var list = _byUser.GetOrAdd(entry.UserId, static _ => []);
        lock (list) { list.Add(entry); }
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<AuditEntry>> GetForUserAsync(string userId, int limit = 50, CancellationToken ct = default)
    {
        if (!_byUser.TryGetValue(userId, out var list))
            return Task.FromResult<IReadOnlyList<AuditEntry>>([]);

        lock (list)
        {
            IReadOnlyList<AuditEntry> page = list
                .OrderByDescending(e => e.CreatedAt, StringComparer.Ordinal)
                .Take(limit)
                .ToList();
            return Task.FromResult(page);
        }
    }
}
