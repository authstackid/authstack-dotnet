using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Newest-first page of users. NextCursor is null on the last page.</summary>
public sealed record UserPage(IReadOnlyList<AuthStackUser> Users, string? NextCursor);

/// <summary>Read-only listing and lookup for the admin Users page — separate from
/// IAuthStackUserStore so a custom store built only for sign-in isn't forced to add pagination it
/// doesn't need. AddAdmin fails fast at startup naming which store is missing this when the admin
/// area is turned on.</summary>
public interface IAuthStackUserQuery
{
    /// <summary>25 users per page, newest first. Pass a previous page's NextCursor to continue;
    /// null for the first page.</summary>
    Task<UserPage> ListNewestFirstAsync(string? cursor, int pageSize = 25);

    /// <summary>Exact, case-insensitive match — same normalization sign-in uses.</summary>
    Task<AuthStackUser?> FindByEmailAsync(string email);

    Task<AuthStackUser?> FindByIdAsync(string userId);
}
