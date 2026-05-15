using System.Collections.Concurrent;
using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Models;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Storage.InMemory;

public class InMemorySessionStore(IOptions<AuthStackOptions> options) : IAuthStackSessionStore
{
    private readonly int _refreshTokenDays = options.Value.RefreshTokenDays;
    private readonly ConcurrentDictionary<string, AuthStackSession> _sessions = new();

    public Task<AuthStackSession> CreateAsync(string userId, string sessionId, string refreshToken, string provider)
    {
        var AuthStackSession = new AuthStackSession
        {
            SessionId = sessionId,
            RefreshToken = refreshToken,
            UserId = userId,
            Provider = provider,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(_refreshTokenDays).ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        _sessions[sessionId] = AuthStackSession;
        return Task.FromResult(AuthStackSession);
    }

    public Task<AuthStackSession?> GetAsync(string sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var AuthStackSession))
            return Task.FromResult<AuthStackSession?>(null);

        // Enforce expiry at the store level for consistency with the DynamoDB TTL contract.
        // Rotated tombstones have a short ExpiresAt set by MarkRotatedAsync and are evicted here.
        if (DateTimeOffset.TryParse(AuthStackSession.ExpiresAt, out var expiresAt) && expiresAt < DateTimeOffset.UtcNow)
        {
            _sessions.TryRemove(sessionId, out _);
            return Task.FromResult<AuthStackSession?>(null);
        }

        return Task.FromResult<AuthStackSession?>(AuthStackSession);
    }

    public Task<bool> MarkRotatedAsync(string sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var session) || session.IsRotated)
            return Task.FromResult(false);

        // 5-minute tombstone: long enough to catch immediate replay, short enough to bound growth.
        var tombstone = new AuthStackSession
        {
            SessionId = session.SessionId,
            RefreshToken = session.RefreshToken,
            UserId = session.UserId,
            Provider = session.Provider,
            CreatedAt = session.CreatedAt,
            IsRotated = true,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5).ToString("O"),
        };
        // TryUpdate is a CAS: succeeds only if the current value is still the same reference.
        // Two concurrent /refresh calls race here — one wins (true), the other sees the tombstone (false).
        return Task.FromResult(_sessions.TryUpdate(sessionId, tombstone, session));
    }

    public Task DeleteAllForUserAsync(string userId)
    {
        var keys = _sessions
            .Where(kv => kv.Value.UserId == userId)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var key in keys)
            _sessions.TryRemove(key, out _);
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string sessionId)
    {
        _sessions.TryRemove(sessionId, out _);
        return Task.CompletedTask;
    }
}
