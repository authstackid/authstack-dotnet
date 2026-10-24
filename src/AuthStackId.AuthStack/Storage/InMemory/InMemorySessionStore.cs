using System.Collections.Concurrent;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemorySessionStore(IOptions<AuthStackOptions> options) : IAuthStackSessionStore, IAuthStackSessionQuery
{
    private readonly int _sessionIdleMinutes = options.Value.SessionIdleMinutes;
    private readonly ConcurrentDictionary<string, AuthStackSession> _sessions = new();

    public Task<AuthStackSession> CreateAsync(string userId, string sessionId, string provider, string loginAt, string? credentialId = null)
    {
        var AuthStackSession = new AuthStackSession
        {
            SessionId = sessionId,
            UserId = userId,
            Provider = provider,
            LoginAt = loginAt,
            CredentialId = credentialId,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(_sessionIdleMinutes).ToString("O"),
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

    public Task<bool> MarkRotatedAsync(string sessionId, string successorSessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var session) || session.IsRotated)
            return Task.FromResult(false);

        // 5-minute tombstone: long enough to catch immediate replay, short enough to bound growth.
        var tombstone = new AuthStackSession
        {
            SessionId = session.SessionId,
            UserId = session.UserId,
            Provider = session.Provider,
            LoginAt = session.LoginAt,
            CredentialId = session.CredentialId,
            CreatedAt = session.CreatedAt,
            IsRotated = true,
            SuccessorSessionId = successorSessionId,
            RotatedAt = DateTimeOffset.UtcNow.ToString("O"),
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

    public Task DeleteAllForCredentialAsync(string userId, string credentialId)
    {
        var keys = _sessions
            .Where(kv => kv.Value.UserId == userId && kv.Value.CredentialId == credentialId)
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

    public Task<IReadOnlyList<AuthStackSession>> GetActiveSessionsAsync(string userId)
    {
        var now = DateTimeOffset.UtcNow;
        IReadOnlyList<AuthStackSession> active = _sessions.Values
            .Where(s => s.UserId == userId && !s.IsRotated
                && DateTimeOffset.TryParse(s.ExpiresAt, out var expiresAt) && expiresAt > now)
            .OrderByDescending(s => s.LoginAt, StringComparer.Ordinal)
            .ToList();
        return Task.FromResult(active);
    }
}
