using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Read-only session listing for the admin User page — separate from
/// IAuthStackSessionStore for the same reason IAuthStackUserQuery is: a custom store built only
/// for sign-in isn't forced to add it. There is no search across all sessions — sessions are
/// secrets keyed by their own value under a TTL, so an admin finds the user first, then the
/// sessions.</summary>
public interface IAuthStackSessionQuery
{
    /// <summary>Active sessions for a user — not rotated, not expired — newest sign-in first.</summary>
    Task<IReadOnlyList<AuthStackSession>> GetActiveSessionsAsync(string userId);
}
