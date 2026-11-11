using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemoryStateStore : IAuthStackStateStore
{
    private const int TtlMinutes = 10;
    // Hard cap on live state entries. Without a bound, an unauthenticated caller can fill the
    // dictionary unboundedly. Expired entries are pruned before each CreateAsync so legitimate
    // traffic never hits the cap under normal load.
    private const int MaxCapacity = 1_000;
    private readonly ConcurrentDictionary<string, AuthStackState> _states = new();
    private readonly ConcurrentDictionary<string, long> _consumedJtis = new();

    public Task CreateAsync(string stateToken, string? codeVerifier = null)
    {
        PurgeExpiredStates();

        if (_states.Count >= MaxCapacity)
            throw new InvalidOperationException("State store capacity exceeded. Too many pending auth flows.");

        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(TtlMinutes);
        var state = new AuthStackState
        {
            StateToken   = stateToken,
            CodeVerifier = codeVerifier,
            ExpiresAt    = expiresAt.ToString("O"),
            Ttl          = expiresAt.ToUnixTimeSeconds(),
            CreatedAt    = DateTimeOffset.UtcNow.ToString("O")
        };

        if (!_states.TryAdd(stateToken, state))
            throw new InvalidOperationException($"State token '{stateToken}' already exists. Possible duplicate or replay attempt.");

        return Task.CompletedTask;
    }

    // Evicts entries whose ExpiresAt has passed. Called before CreateAsync so legitimate traffic
    // never hits MaxCapacity under normal load. The O(n) scan is acceptable — the dictionary is
    // bounded and this runs infrequently relative to request volume.
    private void PurgeExpiredStates()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var (key, state) in _states)
        {
            if (DateTimeOffset.TryParse(state.ExpiresAt, out var exp) && exp < now)
                _states.TryRemove(key, out _);
        }
    }

    public Task<AuthStackState?> GetAsync(string stateToken)
    {
        if (!_states.TryGetValue(stateToken, out var state))
            return Task.FromResult<AuthStackState?>(null);

        // Check expiry using the ISO-8601 string format (consistent with AuthStackSession.ExpiresAt)
        if (IsExpired(state))
        {
            _states.TryRemove(stateToken, out _);
            return Task.FromResult<AuthStackState?>(null);
        }

        return Task.FromResult<AuthStackState?>(state);
    }

    public Task<AuthStackState?> ConsumeAsync(string stateToken)
    {
        // TryRemove hands the entry to exactly one caller; the others find nothing.
        if (!_states.TryRemove(stateToken, out var state) || IsExpired(state))
            return Task.FromResult<AuthStackState?>(null);

        return Task.FromResult<AuthStackState?>(state);
    }

    private static bool IsExpired(AuthStackState state) =>
        !DateTimeOffset.TryParse(state.ExpiresAt, out var expiresAt) || expiresAt < DateTimeOffset.UtcNow;

    public Task PendAsync(string stateToken, string provider, AuthStackUserInfo info)
    {
        if (_states.TryGetValue(stateToken, out var state))
        {
            state.Email = info.Email;
            state.Name = info.Name;
            state.Provider = provider;
            state.Subject = info.Subject;
            state.VerifiedBy = info.VerifiedBy;
        }
        return Task.CompletedTask;
    }

    public Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null)
    {
        if (_states.TryGetValue(stateToken, out var state))
        {
            state.UserId = userId;
            state.SessionId = sessionId;
            state.RedirectUrl = redirectUrl;
        }
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string stateToken)
    {
        _states.TryRemove(stateToken, out _);
        return Task.CompletedTask;
    }

    public Task MarkEmailRevealedAsync(string stateToken)
    {
        if (_states.TryGetValue(stateToken, out var state))
            state.IsEmailRevealed = true;
        return Task.CompletedTask;
    }

    public Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        // TryAdd is lock-free and atomic: only one caller wins the race, all others get false.
        // TTL matches the 5-min JWT lifetime (not the 10-min state TTL) — entries expire naturally.
        var now = DateTimeOffset.UtcNow;

        // A consumed id only has to be remembered while its token could still be replayed. Without
        // this the dictionary kept every id for the life of the process.
        var nowUnix = now.ToUnixTimeSeconds();
        foreach (var (consumed, expiry) in _consumedJtis)
        {
            if (expiry < nowUnix)
                _consumedJtis.TryRemove(consumed, out _);
        }

        var expiryUnix = now.AddMinutes(5).ToUnixTimeSeconds();
        return Task.FromResult(_consumedJtis.TryAdd(jti, expiryUnix));
    }
}
