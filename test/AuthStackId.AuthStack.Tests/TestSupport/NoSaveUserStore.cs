using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A user store that refuses <see cref="SaveAsync"/>, which writes the whole record. A sign-in
/// has to record itself with <see cref="RecordSignInAsync"/>, which writes the last login and the
/// identities only: saving the whole user puts back a lock an admin set while the sign-in waited on a
/// provider or a hook. The in-memory store shares one user instance between the sign-in and the admin, so
/// no test of the endpoints on it can show that, and this is what stands in for the real stores' behaviour.
/// Optionally it also reports the first lookup of an address as finding nobody, as a sign-in does when
/// another request creates the user right after its own lookup.</summary>
internal sealed class NoSaveUserStore(IAuthStackUserStore inner) : IAuthStackUserStore
{
    private readonly HashSet<string> _hiddenOnce = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Makes the next <see cref="GetByEmailAsync"/> for this address answer null, once.</summary>
    public void HideNextLookup(string email) => _hiddenOnce.Add(email);

    public Task<AuthStackUser?> GetAsync(string userId) => inner.GetAsync(userId);

    public Task<AuthStackUser?> GetByEmailAsync(string email) =>
        _hiddenOnce.Remove(email) ? Task.FromResult<AuthStackUser?>(null) : inner.GetByEmailAsync(email);

    public Task SaveAsync(AuthStackUser user) =>
        throw new InvalidOperationException(
            "A sign-in saved the whole user. It has to record itself with RecordSignInAsync, so it cannot undo a lock.");

    public Task RecordSignInAsync(AuthStackUser user) => inner.RecordSignInAsync(user);

    public Task<AuthStackUser> CreateAsync(AuthStackUser user) => inner.CreateAsync(user);
}
