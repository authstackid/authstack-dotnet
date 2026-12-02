using System.Globalization;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Saml;

/// <summary>What the SAML routes write to the record of attempts (<see cref="IAuthStackSamlAttemptStore"/>):
/// a start at <c>/login</c>, and the answer at <c>/callback</c>, put on its start when the start is still
/// in the ring, or kept as an attempt of its own when not.</summary>
/// <remarks>
/// <para>
/// The record is read only in the admin area, so without <c>AddAdmin</c> and its access check nothing is
/// written, and the log is what's left. Nor is anything written when the store is the no-op one, as for an
/// app's own store set without one, so no reference names an attempt that wasn't kept. A write that fails
/// is logged and never stops a sign-in.
/// </para>
/// <para>
/// An attempt's id is the AuthnRequest's id, and carries the slot of its ring: an underscore, since an
/// <c>xs:ID</c> must not start with a digit, three digits of slot, then a random token. The callback
/// finds the start from the id the response names, with no index, even for a response refused before
/// its signature was checked. Its reference, which the browser's setup error shows, is the 8 characters
/// after the underscore.
/// </para>
/// </remarks>
internal sealed class SamlAttemptRecord(
    IAuthStackSamlAttemptStore store,
    IServiceProvider services,
    TimeProvider time,
    ILogger<SamlAttemptRecord> logger)
{
    /// <summary>The length of an attempt's reference.</summary>
    internal const int ReferenceLength = 8;

    private const int SlotDigits = 3;

    private readonly bool _on = services.GetService<AdminOptions>() is { AccessCheck: not null }
        && store is not NoOpSamlAttemptStore;

    /// <summary>Whether attempts are recorded: the admin area, which reads them, is on, and the store keeps
    /// them.</summary>
    public bool IsOn => _on;

    /// <summary>Makes the id of a new AuthnRequest, and records its start.</summary>
    /// <param name="provider">The provider's id.</param>
    /// <param name="callbackUrl">The callback the request names.</param>
    /// <returns>The AuthnRequest's id.</returns>
    public async Task<string> StartAsync(string provider, string callbackUrl, CancellationToken ct = default)
    {
        if (!_on)
            return NewId(0);

        try
        {
            var slot = await store.NextSlotAsync(provider, ct);
            var id = NewId(slot);
            await store.WriteAsync(slot, new SamlAttempt(id, provider, callbackUrl, Now(), null), ct);
            return id;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Could not record the start of a SAML sign-in for provider {Provider}", provider);
            return NewId(0);
        }
    }

    /// <summary>Records how an attempt ended at the callback: on its start when the response names one the
    /// ring still holds unanswered, else as an attempt of its own.</summary>
    /// <param name="provider">The provider's id.</param>
    /// <param name="callbackUrl">The callback the answer was posted to.</param>
    /// <param name="outcome">See <see cref="SamlAnswer.Outcome"/>.</param>
    /// <param name="reason">The setup reason, for <c>provider_setup_error</c>.</param>
    /// <param name="facts">What the response said.</param>
    /// <returns>The attempt's reference, or null when nothing was recorded.</returns>
    public async Task<string?> AnswerAsync(
        string provider, string callbackUrl, string outcome, string? reason, SamlFacts facts, CancellationToken ct = default)
    {
        if (!_on)
            return null;

        var answer = new SamlAnswer(Now(), outcome, reason, facts);
        try
        {
            if (facts.RequestId is { } requestId && SlotOf(requestId) is { } startSlot
                && await store.AnswerAsync(provider, startSlot, requestId, answer, ct))
                return ReferenceOf(requestId);

            var slot = await store.NextSlotAsync(provider, ct);
            var id = NewId(slot);
            await store.WriteAsync(slot, new SamlAttempt(id, provider, callbackUrl, null, answer), ct);
            return ReferenceOf(id);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Could not record the answer to a SAML sign-in for provider {Provider}", provider);
            return null;
        }
    }

    /// <summary>An attempt's reference: the 8 characters after the underscore, its slot and the start of
    /// its random token.</summary>
    internal static string ReferenceOf(string attemptId) =>
        attemptId.Length > ReferenceLength ? attemptId.Substring(1, ReferenceLength) : attemptId;

    /// <summary>The ring slot an attempt id carries, or null for an id that carries none: the response's
    /// <c>InResponseTo</c> is whatever the sender wrote.</summary>
    internal static int? SlotOf(string attemptId)
    {
        if (attemptId.Length <= SlotDigits || attemptId[0] != '_')
            return null;
        var digits = attemptId.AsSpan(1, SlotDigits);
        foreach (var c in digits)
        {
            if (c is < '0' or > '9')
                return null;
        }
        var slot = int.Parse(digits, CultureInfo.InvariantCulture);
        return slot < SamlAttemptRing.Size ? slot : null;
    }

    private static string NewId(int slot) =>
        "_" + slot.ToString("D3", CultureInfo.InvariantCulture) + SecretTokens.New();

    private string Now() => time.GetUtcNow().ToString("O");
}
