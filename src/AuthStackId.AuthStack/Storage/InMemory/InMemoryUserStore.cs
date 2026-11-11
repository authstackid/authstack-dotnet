using System.Collections.Concurrent;
using System.Globalization;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemoryUserStore : IAuthStackUserStore, IAuthStackUserQuery
{
    private readonly ConcurrentDictionary<string, AuthStackUser> _byId = new();
    private readonly ConcurrentDictionary<string, AuthStackUser> _byEmail = new();

    public Task<AuthStackUser?> GetAsync(string userId) =>
        Task.FromResult(_byId.GetValueOrDefault(userId));

    public Task<AuthStackUser?> GetByEmailAsync(string email) =>
        Task.FromResult(_byEmail.GetValueOrDefault(email.ToLowerInvariant()));

    public Task SaveAsync(AuthStackUser user)
    {
        _byId[user.UserId] = user;
        _byEmail[user.Email.ToLowerInvariant()] = user;
        return Task.CompletedTask;
    }

    public Task RecordSignInAsync(AuthStackUser user)
    {
        // The stored instance is the one callers hold, so assigning to it keeps its lock fields.
        if (_byId.TryGetValue(user.UserId, out var stored))
        {
            stored.LastLoginAt = user.LastLoginAt;
            stored.Identities = user.Identities;
        }
        return Task.CompletedTask;
    }

    public Task<AuthStackUser> CreateAsync(AuthStackUser user)
    {
        var normalizedEmail = user.Email.ToLowerInvariant();
        if (!_byEmail.TryAdd(normalizedEmail, user))
            throw new InvalidOperationException($"A user with email '{normalizedEmail}' already exists.");
        _byId[user.UserId] = user;
        return Task.FromResult(user);
    }

    public Task<UserPage> ListNewestFirstAsync(string? cursor, int pageSize = 25)
    {
        // Offset cursor — fine for tests and small-scale local dev, the only use InMemory is for.
        // Not the keyset scheme the real stores use, and not meant to be parsed by callers either way.
        var offset = cursor is null ? 0 : int.Parse(cursor, CultureInfo.InvariantCulture);
        var ordered = _byId.Values
            .OrderByDescending(u => u.CreatedAt, StringComparer.Ordinal)
            .Skip(offset)
            .Take(pageSize + 1)
            .ToList();

        var hasMore = ordered.Count > pageSize;
        var page = ordered.Take(pageSize).ToList();
        var nextCursor = hasMore ? (offset + pageSize).ToString(CultureInfo.InvariantCulture) : null;
        return Task.FromResult(new UserPage(page, nextCursor));
    }

    public Task<AuthStackUser?> FindByEmailAsync(string email) => GetByEmailAsync(email);

    public Task<AuthStackUser?> FindByIdAsync(string userId) => GetAsync(userId);
}
