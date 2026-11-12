using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Services;

/// <summary>A finished sign-in: the session made for it, and where the hook wants the person to land.</summary>
/// <param name="User">The account signed in to.</param>
/// <param name="SessionId">The new session: the refresh cookie's value.</param>
/// <param name="RedirectUrl">The hook's destination once checked (<c>HookRedirect</c>), or null for the
/// frontend's own.</param>
internal sealed record SignedIn(AuthStackUser User, string SessionId, string? RedirectUrl);
