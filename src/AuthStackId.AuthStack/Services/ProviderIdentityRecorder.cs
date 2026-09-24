using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Services;

/// <summary>
/// Records which provider account proved a user's email address, and reports when it disagrees
/// with what was recorded before.
/// </summary>
/// <remarks>
/// The email address stays the identity; this is evidence kept beside it. It exists for the one
/// failure the identity model cannot otherwise see: an address that has been reassigned to someone
/// else and verified all over again by its new owner.
/// </remarks>
internal static class ProviderIdentityRecorder
{
    /// <summary>
    /// Records <paramref name="subject"/> against <paramref name="provider"/> on the user, and
    /// returns true when a <em>different</em> subject was already recorded for that provider.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A true result proves nothing on its own: the same verified address arriving with a new
    /// provider account is either someone who deleted and recreated their account there, or an
    /// address that has changed hands. Nothing tells those apart automatically, which is why the
    /// caller logs rather than refuses.
    /// </para>
    /// <para>
    /// No recorded identity is normal and never an anomaly — a magic-link user has no provider
    /// account at all, and neither does anyone whose last sign-in predates this record. It follows
    /// that the check only helps from the second sign-in with a given provider onward.
    /// </para>
    /// </remarks>
    internal static bool Record(AuthStackUser user, string provider, string subject)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        if (!user.Identities.TryGetValue(provider, out var known))
        {
            user.Identities[provider] = new ProviderIdentity
            {
                Subject     = subject,
                FirstSeenAt = now,
                LastSeenAt  = now
            };
            return false;
        }

        var changed = !string.Equals(known.Subject, subject, StringComparison.Ordinal);
        if (changed)
        {
            // Take the new subject as current. Refusing here would lock out the more likely of the
            // two explanations — someone who recreated their account at the provider — and the
            // address itself is still verified either way.
            known.Subject     = subject;
            known.FirstSeenAt = now;
        }

        known.LastSeenAt = now;
        return changed;
    }
}
