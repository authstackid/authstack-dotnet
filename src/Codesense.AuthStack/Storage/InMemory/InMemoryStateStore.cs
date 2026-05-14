using System.Collections.Concurrent;
using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage.InMemory;

public class InMemoryStateStore : IAuthStackStateStore
{
    private const int TtlMinutes = 10;
    private readonly ConcurrentDictionary<string, AuthStackState> _states = new();

    public Task CreateAsync(string stateToken)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(TtlMinutes);
        var AuthStackState = new AuthStackState
        {
            StateToken = stateToken,
            ExpiresAt = expiresAt.ToString("O"),
            Ttl = expiresAt.ToUnixTimeSeconds(),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        
        if (!_states.TryAdd(stateToken, AuthStackState))
            throw new InvalidOperationException($"State token '{stateToken}' already exists. Possible duplicate or replay attempt.");
        
        return Task.CompletedTask;
    }

    public Task<AuthStackState?> GetAsync(string stateToken)
    {
        if (!_states.TryGetValue(stateToken, out var state))
            return Task.FromResult<AuthStackState?>(null);

        // Check expiry using the ISO-8601 string format (consistent with AuthStackSession.ExpiresAt)
        if (!DateTimeOffset.TryParse(state.ExpiresAt, out var expiresAt) || expiresAt < DateTimeOffset.UtcNow)
        {
            _states.TryRemove(stateToken, out _);
            return Task.FromResult<AuthStackState?>(null);
        }

        return Task.FromResult<AuthStackState?>(state);
    }

    public Task PendAsync(string stateToken, string email, string? displayName, string provider)
    {
        if (_states.TryGetValue(stateToken, out var state))
        {
            state.Email = email;
            state.DisplayName = displayName;
            state.Provider = provider;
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
}
