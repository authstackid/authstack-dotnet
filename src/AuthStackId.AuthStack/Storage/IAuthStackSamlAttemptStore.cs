namespace AuthStackId.AuthStack.Storage;

/// <summary>The record of SAML sign-in attempts the admin area reads to say which side of a SAML setup is
/// wrong: a ring of <see cref="SamlAttemptRing.Size"/> attempts per provider, in which a new attempt
/// overwrites the oldest.</summary>
/// <remarks>
/// <para>
/// <c>/saml/{provider}/login</c> and <c>/saml/{provider}/callback</c> take anyone's requests, so the
/// record never grows with them: a counter per provider picks the slot, and a flood of requests pushes
/// older attempts out but leaves the provider with <see cref="SamlAttemptRing.Size"/>. Only configured
/// providers have a ring.
/// </para>
/// <para>
/// Storage that comes with the admin area, as <see cref="IAuthStackAuditStore"/> does. Every built-in
/// store call registers one, and nothing is written to it unless the app calls <c>AddAdmin</c>. A write
/// that fails is logged and never stops a sign-in.
/// </para>
/// </remarks>
public interface IAuthStackSamlAttemptStore
{
    /// <summary>Moves the provider's counter on by one, atomically, and returns the slot it lands on:
    /// the counter modulo <see cref="SamlAttemptRing.Size"/>.</summary>
    Task<int> NextSlotAsync(string provider, CancellationToken ct = default);

    /// <summary>Writes an attempt into a slot of its provider's ring, replacing whatever was there.</summary>
    Task WriteAsync(int slot, SamlAttempt attempt, CancellationToken ct = default);

    /// <summary>Puts an answer on the attempt in a slot, only when the slot still holds that attempt and
    /// it has no answer yet. Atomic: of two answers to one attempt, one is kept.</summary>
    /// <returns>Whether the answer was put on the attempt.</returns>
    Task<bool> AnswerAsync(string provider, int slot, string attemptId, SamlAnswer answer, CancellationToken ct = default);

    /// <summary>The attempt in a slot of a provider's ring, or null when the slot is empty.</summary>
    Task<SamlAttempt?> GetAsync(string provider, int slot, CancellationToken ct = default);

    /// <summary>Every attempt in a provider's ring, in no particular order.</summary>
    Task<IReadOnlyList<SamlAttempt>> ListAsync(string provider, CancellationToken ct = default);

    /// <summary>Removes a provider's ring and its counter, as when the provider is deleted in the admin area.
    /// A provider added later under the same id starts a ring of its own.</summary>
    Task DeleteAsync(string provider, CancellationToken ct = default);
}

/// <summary>The size of a provider's ring of SAML attempts.</summary>
public static class SamlAttemptRing
{
    /// <summary>How many attempts each SAML provider keeps. Fixed: enough to see a pattern over a day of
    /// sign-ins at a small company, small enough that a flood costs nothing to keep.</summary>
    public const int Size = 200;

    /// <summary>The slot a counter value lands on.</summary>
    public static int SlotOf(long counter) => (int)(counter % Size);
}
