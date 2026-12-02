using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The admin area's SAML page for one provider: the values to give the IdP, what the app trusts,
/// and the recent attempts from the record (<see cref="IAuthStackSamlAttemptStore"/>), each with the line
/// that says which side to fix. Mapped by <see cref="AdminEndpoints.AddAdminRoutes"/>.</summary>
internal static class AdminSamlEndpoints
{
    /// <summary>The provider's page: its setup on both sides, the count of each outcome, and its attempts,
    /// newest first.</summary>
    internal static async Task<IResult> GetProvider(
        string provider,
        string prefix,
        SamlProviders providers,
        IAuthStackSamlAttemptStore store,
        IOptions<AuthStackOptions> options,
        TimeProvider time,
        HttpContext context)
    {
        if (await providers.FindAsync(provider, context.RequestAborted) is not { } samlProvider)
            return Results.NotFound();

        var explained = await ExplainAsync(samlProvider, store, time, context.RequestAborted);
        var sites = AuthStackSite.All(options.Value);
        var entry = samlProvider.Entry;

        return Results.Json(new
        {
            id = samlProvider.Id,
            recording = store is not NoOpSamlAttemptStore,
            ringSize = SamlAttemptRing.Size,
            giveToIdp = new
            {
                spEntityId = samlProvider.SpEntityId,
                callbackUrls = sites.Select(site => SamlEndpoints.CallbackUrl(site, prefix, samlProvider.Id)),
                metadataUrls = sites.Select(site =>
                    $"{site.BackendUrl}{RoutePath.Of(prefix, $"saml/{samlProvider.Id}/metadata")}"),
            },
            trusted = await TrustedAsync(samlProvider, context.RequestAborted),
            emailDomains = samlProvider.EmailDomains.Order(StringComparer.Ordinal),
            counts = SamlAttemptRules.Count(explained).Select(c => new { outcome = c.Outcome, reason = c.Reason, count = c.Count }),
            attempts = explained.Select(Attempt),
            metadataUrl = entry.MetadataUrl,
        }, AdminEndpoints.AdminJson);
    }

    /// <summary>The attempt a reference names, which the customer's IT admin quoted from the error screen.</summary>
    internal static async Task<IResult> FindAttempt(
        string provider,
        string reference,
        SamlProviders providers,
        IAuthStackSamlAttemptStore store,
        TimeProvider time,
        HttpContext context)
    {
        if (await providers.FindAsync(provider, context.RequestAborted) is not { } samlProvider)
            return Results.NotFound();

        var explained = await ExplainAsync(samlProvider, store, time, context.RequestAborted);
        var found = explained.FirstOrDefault(e =>
            string.Equals(SamlAttemptRecord.ReferenceOf(e.Attempt.Id), reference.Trim(), StringComparison.Ordinal));
        return found is null ? Results.NotFound() : Results.Json(Attempt(found), AdminEndpoints.AdminJson);
    }

    private static async Task<IReadOnlyList<SamlAttemptRules.Explained>> ExplainAsync(
        SamlProvider provider, IAuthStackSamlAttemptStore store, TimeProvider time, CancellationToken ct)
    {
        var attempts = await store.ListAsync(provider.Id, ct);
        return SamlAttemptRules.Explain(attempts, provider, time.GetUtcNow());
    }

    private static async Task<object> TrustedAsync(SamlProvider provider, CancellationToken ct)
    {
        try
        {
            var idp = await provider.GetIdpAsync(ct);
            return new
            {
                entityId = idp.EntityId,
                ssoUrl = idp.SsoUrl.ToString(),
                certificates = idp.SigningCertificates.Select(SamlResponseFacts.Fact),
                error = (string?)null,
            };
        }
        catch (SamlMetadataException)
        {
            return new
            {
                entityId = (string?)null,
                ssoUrl = (string?)null,
                certificates = Array.Empty<SamlCertificateFact>(),
                error = (string?)$"The IdP's metadata couldn't be fetched from {provider.Entry.MetadataUrl}. The log has the error.",
            };
        }
    }

    private static object Attempt(SamlAttemptRules.Explained explained)
    {
        var attempt = explained.Attempt;
        // The full request id is no secret, but the page needs only its reference to tell attempts apart.
        var facts = attempt.Answer?.Facts is { } answered
            ? answered with { RequestId = answered.RequestId is { } id ? SamlAttemptRecord.ReferenceOf(id) : null }
            : null;
        return new
        {
            reference = SamlAttemptRecord.ReferenceOf(attempt.Id),
            startedAt = attempt.StartedAt,
            answeredAt = attempt.Answer?.At,
            outcome = explained.Outcome,
            reason = explained.Reason,
            callbackUrl = attempt.CallbackUrl,
            facts,
            line = explained.Line is { } line ? new { rule = line.Rule, side = line.Side, text = line.Text } : null,
        };
    }
}
