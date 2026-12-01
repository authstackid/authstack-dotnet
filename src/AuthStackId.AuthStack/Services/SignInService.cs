using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Services;

/// <summary>
/// The one sign-in sequence every method goes through: find or make the account, check the lock, record
/// the sign-in and the provider identity, run the hook, count it, and make the session. The OAuth callback,
/// <c>/register</c>, the magic link and the passkey sign-in call it, so none of them can leave a step out.
/// </summary>
/// <remarks>
/// It comes in two parts because an account is found two ways: by the address a method proved, with
/// <see cref="FindOrCreateAsync"/>, or by a passkey's owner, with <see cref="ForUser"/>. Both make the
/// checks, only such an account can be signed in with <see cref="SignInAsync"/>, and the OAuth web flow
/// stops after the lookup when the address has no account, to ask the person first. The answer to the
/// browser is the endpoint's, since it differs: a redirect from the callback, tokens from the others.
/// </remarks>
internal sealed class SignInService(
    IAuthStackUserStore users,
    IAuthStackSessionStore sessions,
    IAuthStackHooks hooks,
    IAuthStackStatsStore stats,
    IAuthService auth,
    ILogger<SignInService> logger)
{
    /// <summary>The account of an address a sign-in method has just proved, or a new one when the address
    /// has none.</summary>
    /// <param name="email">The proved address, as the method normalised it.</param>
    /// <param name="provider">The provider id the sign-in is recorded under: an OAuth provider's,
    /// <c>magic-link</c> or <c>passkey</c>.</param>
    /// <param name="subject">The provider's own id for the person, kept beside the address as evidence
    /// (<see cref="ProviderIdentityRecorder"/>); null for a method that has none.</param>
    /// <param name="newAccount">The account to make when the address has none, or null to make none, as
    /// the OAuth web flow, which asks the person first.</param>
    /// <returns>The account, or why there is none: <see cref="SignInRefusal.NoAccount"/> when none was to
    /// be made, <see cref="SignInRefusal.UserLocked"/>, or <see cref="SignInRefusal.Conflict"/> when
    /// another sign-in made the address's account meanwhile and this one may not join it
    /// (<see cref="NewAccount"/>).</returns>
    internal async Task<AccountLookup> FindOrCreateAsync(
        string email, string provider, string? subject, NewAccount? newAccount)
    {
        var existing = await users.GetByEmailAsync(email);
        if (existing is null)
        {
            if (newAccount is null)
                return new AccountLookup(null, SignInRefusal.NoAccount);

            var user = MakeUser(email, provider, subject, newAccount);
            try
            {
                await users.CreateAsync(user);
                return new AccountLookup(new SignInAccount(user, IsNew: true, provider, subject), default);
            }
            catch (InvalidOperationException) when (newAccount.JoinIfMadeMeanwhile)
            {
                // Another sign-in made the address's account between the lookup above and the create, as
                // two clicks of one magic link do. The address is proved either way, so this joins it.
                existing = await users.GetByEmailAsync(email);
                if (existing is null)
                    throw;
            }
            catch (InvalidOperationException)
            {
                return new AccountLookup(null, SignInRefusal.Conflict);
            }
        }

        return ForUser(existing, provider, subject);
    }

    /// <summary>The account of a user found another way, as a passkey names its own: refused when the
    /// user is locked.</summary>
    internal AccountLookup ForUser(AuthStackUser user, string provider, string? subject = null) =>
        user.LockedAt is not null
            ? new AccountLookup(null, SignInRefusal.UserLocked)
            : new AccountLookup(new SignInAccount(user, IsNew: false, provider, subject), default);

    /// <summary>Signs the account in: records the sign-in on an account that already existed, runs
    /// <see cref="IAuthStackHooks.OnSignedInAsync"/>, counts the sign-in, and makes the session.</summary>
    /// <param name="account">From <see cref="FindOrCreateAsync"/> or <see cref="ForUser"/>.</param>
    /// <param name="site">The site the sign-in is on, which a redirect the hook returns has to stay on;
    /// null for a request on none of the app's sites, which lets through a path only
    /// (<see cref="HookRedirect"/>).</param>
    /// <param name="credentialId">The passkey that signed in, so removing it ends the session; null for
    /// any other method.</param>
    internal async Task<SignedIn> SignInAsync(SignInAccount account, AuthStackSite? site, string? credentialId = null)
    {
        var user = account.User;
        var now = DateTimeOffset.UtcNow.ToString("O");

        if (!account.IsNew)
        {
            user.LastLoginAt = now;
            if (account.Subject is not null)
                RecordIdentity(user, account.Provider, account.Subject);
            // The last login and the identities only, never the whole record, so it cannot put back a
            // lock an admin set while this sign-in waited on a provider.
            await users.RecordSignInAsync(user);
        }

        var hookResult = await RunHookAsync(user, account.Provider, account.IsNew);
        await SignInStatsRecorder.RecordAsync(stats, user.UserId, account.IsNew, logger);

        var sessionId = auth.CreateRefreshToken();
        await sessions.CreateAsync(user.UserId, sessionId, account.Provider, now, credentialId);

        return new SignedIn(user, sessionId, HookRedirect.Of(hookResult, site, logger));
    }

    private static AuthStackUser MakeUser(string email, string provider, string? subject, NewAccount newAccount)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var user = new AuthStackUser
        {
            UserId = Guid.NewGuid().ToString("N"),
            Email = email,
            Name = newAccount.Name,
            CreatedAt = now,
            LastLoginAt = now,
        };

        // A first sign-in, so there is nothing recorded to disagree with: the answer is always false.
        if (subject is not null)
            ProviderIdentityRecorder.Record(user, provider, subject);
        return user;
    }

    /// <summary>Records the provider identity behind this sign-in and logs a disagreement with what
    /// was recorded before. Never refuses — see <see cref="ProviderIdentityRecorder"/>.</summary>
    private void RecordIdentity(AuthStackUser user, string provider, string subject)
    {
        if (!ProviderIdentityRecorder.Record(user, provider, subject))
            return;

        logger.LogWarning(
            "Provider identity changed for user {UserId} on {Provider} — the address is verified, but " +
            "by a different provider account than before. Either the account was recreated there, or " +
            "the address has changed hands.",
            user.UserId, provider);
    }

    /// <summary>The app's hook. One that throws is logged and the sign-in goes on as if it had returned
    /// <see cref="AuthStackResult.Default"/>: by then the account is made or recorded, and failing the
    /// request would leave the person with an account and no way in but to start again.</summary>
    private async Task<AuthStackResult> RunHookAsync(AuthStackUser user, string provider, bool isNew)
    {
        try
        {
            return await hooks.OnSignedInAsync(user, provider, isNew);
        }
        catch (Exception ex)
        {
            logger.LogWarning(
                ex, "OnSignedInAsync threw for user {UserId} signing in with {Provider}; signing in with the default destination",
                user.UserId, provider);
            return AuthStackResult.Default();
        }
    }
}
