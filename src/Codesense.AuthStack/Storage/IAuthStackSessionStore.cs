using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Storage;

public interface IAuthStackSessionStore
{
    /// <param name="sessionId">Opaque ID that goes in the cookie.</param>
    /// <param name="refreshToken">Server-side credential — never exposed to the client.</param>
    Task<AuthStackSession> CreateAsync(string userId, string sessionId, string refreshToken, string provider);
    Task<AuthStackSession?> GetAsync(string sessionId);
    /// <summary>Atomically mark a session as consumed by rotation. The tombstone is kept for a short
    /// detection window so /refresh can distinguish reuse of a stale cookie (triggers cascade revocation)
    /// from a cookie that expired or was never issued.</summary>
    /// <returns>true if this caller won the CAS and owns the rotation; false if a concurrent
    /// request already rotated this session — caller must return 401 without creating a new session.</returns>
    Task<bool> MarkRotatedAsync(string sessionId);
    /// <summary>Delete all sessions (live and rotated tombstones) for a user.
    /// Called on reuse detection to ensure neither the attacker nor the real user
    /// retains a valid session — both must re-authenticate (RFC 6819 §5.2.2.3).</summary>
    Task DeleteAllForUserAsync(string userId);
    Task DeleteAsync(string sessionId);
}
