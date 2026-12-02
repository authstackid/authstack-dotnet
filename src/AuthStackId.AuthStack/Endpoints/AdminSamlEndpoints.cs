using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static AuthStackId.AuthStack.Endpoints.AdminEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The admin area's SAML providers, under <c>/admin/api/saml/providers</c>: every provider, from the
/// settings and added here, and for those added here, add, edit, disable, enable and delete
/// (<see cref="IAuthStackSamlProviderStore"/>). A provider's page has the values to give the IdP, what the
/// app trusts, and the recent attempts from the record (<see cref="IAuthStackSamlAttemptStore"/>), each with
/// the line that says which side to fix. Mapped by <see cref="AdminEndpoints.AddAdminRoutes"/>.</summary>
/// <remarks>
/// A provider of the settings is shown, marked as such, and changed only in the settings. A change here
/// takes effect at the next sign-in on every app instance, and writes an <c>Information</c> line naming the
/// admin and the provider.
/// </remarks>
internal static class AdminSamlEndpoints
{
    /// <summary>A provider's <c>source</c>: a SAML entry of the settings.</summary>
    internal const string FromSettings = "settings";

    /// <summary>A provider's <c>source</c>: added in the admin area.</summary>
    internal const string FromAdmin = "admin";

    // A change of enabled that lost to another change is tried again on the newer version, this many times.
    private const int ToggleRounds = 3;

    private static readonly JsonNamingPolicy FieldNames = JsonNamingPolicy.CamelCase;

    /// <summary>Maps the routes onto the admin API's group.</summary>
    internal static void Map(IEndpointRouteBuilder api, string prefix)
    {
        var providers = api.MapGroup("saml/providers");
        providers.MapGet("", (SamlProviders registry, IAuthStackSamlAttemptStore attempts, IOptions<AuthStackOptions> options,
            TimeProvider time, HttpContext context) => List(prefix, registry, attempts, options, time, context));
        providers.MapPost("", Create);
        providers.MapGet("{provider}", (string provider, SamlProviders registry, IAuthStackSamlAttemptStore attempts,
            IOptions<AuthStackOptions> options, TimeProvider time, HttpContext context) =>
            GetProvider(provider, prefix, registry, attempts, options, time, context));
        providers.MapPut("{provider}", Update);
        providers.MapPost("{provider}/enable", (string provider, SamlProviders registry, TimeProvider time,
            HttpContext context, ILogger<LogCategory> logger) => SetEnabled(provider, true, registry, time, context, logger));
        providers.MapPost("{provider}/disable", (string provider, SamlProviders registry, TimeProvider time,
            HttpContext context, ILogger<LogCategory> logger) => SetEnabled(provider, false, registry, time, context, logger));
        providers.MapDelete("{provider}", Delete);
        providers.MapGet("{provider}/attempts/{reference}", FindAttempt);
    }

    /// <summary>The fields of the add and edit forms. A field left out takes its default on an add and
    /// keeps nothing of the stored value on an edit: the form sends them all.</summary>
    internal sealed record ProviderForm(
        string? Id,
        string? Name,
        bool? Enabled,
        string? MetadataUrl,
        string? IdpEntityId,
        string? SsoUrl,
        string? IdpCertificate,
        string[]? EmailDomains,
        string? NameIdFormat,
        bool? SignRequests,
        bool? ForceAuthn,
        double? MetadataRefreshIntervalHours,
        int? HttpTimeoutSeconds,
        long? Version);

    /// <summary>Every SAML provider, with its source, its domains, on or off, and its last attempt's
    /// outcome; and what the add form shows first: the values to give an IdP, with <c>{id}</c> where the
    /// new provider's id goes.</summary>
    internal static async Task<IResult> List(
        string prefix,
        SamlProviders registry,
        IAuthStackSamlAttemptStore attempts,
        IOptions<AuthStackOptions> options,
        TimeProvider time,
        HttpContext context)
    {
        var ct = context.RequestAborted;
        var opts = options.Value;
        var sites = AuthStackSite.All(opts);
        var all = await registry.ListAllAsync(ct);

        var rows = new List<object>();
        foreach (var provider in all)
        {
            var last = (await ExplainAsync(provider, attempts, time, ct)).FirstOrDefault();
            rows.Add(new
            {
                id = provider.Id,
                name = provider.Name,
                source = provider.Stored is null ? FromSettings : FromAdmin,
                enabled = provider.Stored?.Enabled ?? true,
                emailDomains = provider.EmailDomains.Order(StringComparer.Ordinal),
                lastAttempt = last is null ? null : new { outcome = last.Outcome, reason = last.Reason, at = last.LastAt },
            });
        }

        return Results.Json(new
        {
            canAdd = AddRefusal(registry, opts) is null,
            cannotAddReason = AddRefusal(registry, opts),
            canSignRequests = SamlSettingsValidator.CanSign(opts.Saml.SpCertificate, opts.Saml.SpPrivateKey),
            giveToIdp = new
            {
                spEntityId = opts.Saml.SpEntityId,
                callbackUrls = sites.Select(site => SamlEndpoints.CallbackUrl(site, prefix, "{id}")),
                metadataUrls = sites.Select(site => MetadataUrl(site, prefix, "{id}")),
            },
            providers = rows,
        }, AdminJson);
    }

    /// <summary>The provider's page: its setup on both sides, the count of each outcome, and its attempts,
    /// newest first; for a provider added here, its form's fields too.</summary>
    internal static async Task<IResult> GetProvider(
        string provider,
        string prefix,
        SamlProviders registry,
        IAuthStackSamlAttemptStore store,
        IOptions<AuthStackOptions> options,
        TimeProvider time,
        HttpContext context)
    {
        if (await registry.FindAnyAsync(provider, context.RequestAborted) is not { } samlProvider)
            return Results.NotFound();

        var explained = await ExplainAsync(samlProvider, store, time, context.RequestAborted);
        var sites = AuthStackSite.All(options.Value);
        var entry = samlProvider.Entry;

        return Results.Json(new
        {
            id = samlProvider.Id,
            name = samlProvider.Name,
            source = samlProvider.Stored is null ? FromSettings : FromAdmin,
            enabled = samlProvider.Stored?.Enabled ?? true,
            stored = samlProvider.Stored is { } stored ? Record(stored) : null,
            canSignRequests = SamlSettingsValidator.CanSign(options.Value.Saml.SpCertificate, options.Value.Saml.SpPrivateKey),
            recording = store is not NoOpSamlAttemptStore,
            ringSize = SamlAttemptRing.Size,
            giveToIdp = new
            {
                spEntityId = samlProvider.SpEntityId,
                callbackUrls = sites.Select(site => SamlEndpoints.CallbackUrl(site, prefix, samlProvider.Id)),
                metadataUrls = sites.Select(site => MetadataUrl(site, prefix, samlProvider.Id)),
            },
            trusted = await TrustedAsync(samlProvider, context.RequestAborted),
            emailDomains = samlProvider.EmailDomains.Order(StringComparer.Ordinal),
            counts = SamlAttemptRules.Count(explained).Select(c => new { outcome = c.Outcome, reason = c.Reason, count = c.Count }),
            attempts = explained.Select(Attempt),
            metadataUrl = entry.MetadataUrl,
        }, AdminJson);
    }

    /// <summary>Adds a provider, once it passes the checks of a save (<see cref="SamlProviderChecks"/>).</summary>
    internal static async Task<IResult> Create(
        JsonBody<ProviderForm> json,
        SamlProviders registry,
        SamlProviderChecks checks,
        IOptions<AuthStackOptions> options,
        TimeProvider time,
        HttpContext context,
        ILogger<LogCategory> logger)
    {
        if (json.Failed)
            return json.Error;
        if (AddRefusal(registry, options.Value) is { } refusal)
            return Refused(StatusCodes.Status409Conflict, "cannot_add", refusal);
        var store = registry.Store!;

        var form = json.Value;
        var actor = Actor(context);
        var now = time.GetUtcNow().ToString("O");
        var candidate = Apply(form, new StoredSamlProvider
        {
            Id = (form.Id ?? string.Empty).Trim(),
            Name = string.Empty,
            CreatedBy = actor,
            CreatedAt = now,
            UpdatedBy = actor,
            UpdatedAt = now,
        });

        if (await checks.CheckAsync(candidate, isNew: true, context.RequestAborted) is { Count: > 0 } errors)
            return Invalid(errors);

        if (await store.CreateAsync(Normalized(candidate), context.RequestAborted) is not { } created)
            return Refused(StatusCodes.Status409Conflict, "id_taken",
                $"A SAML provider with the id '{candidate.Id}' was added here meanwhile. Choose another id.");

        logger.LogInformation("SAML provider {Provider} added in the admin area by user {Admin}", created.Id, AdminId(context));
        return Results.Json(Record(created), AdminJson, statusCode: StatusCodes.Status201Created);
    }

    /// <summary>Saves an edit of a provider added here, made on the version the form was opened on.</summary>
    internal static async Task<IResult> Update(
        string provider,
        JsonBody<ProviderForm> json,
        SamlProviders registry,
        SamlProviderChecks checks,
        TimeProvider time,
        HttpContext context,
        ILogger<LogCategory> logger)
    {
        if (json.Failed)
            return json.Error;
        var (refused, current) = await StoredAsync(provider, registry, context.RequestAborted);
        if (current is null)
            return refused!;

        var form = json.Value;
        if (form.Version is not { } version)
            return Invalid([new SamlFieldError(nameof(ProviderForm.Version), "Version must be the version the form was opened on.")]);

        var actor = Actor(context);
        var candidate = Apply(form, current with
        {
            Version = version,
            UpdatedBy = actor,
            UpdatedAt = time.GetUtcNow().ToString("O"),
        });

        if (await checks.CheckAsync(candidate, isNew: false, context.RequestAborted) is { Count: > 0 } errors)
            return Invalid(errors);

        if (await registry.Store!.UpdateAsync(Normalized(candidate), context.RequestAborted) is not { } updated)
            return Changed();

        logger.LogInformation("SAML provider {Provider} changed in the admin area by user {Admin}", updated.Id, AdminId(context));
        return Results.Json(Record(updated), AdminJson);
    }

    /// <summary>Turns a provider added here on or off. Off, it refuses sign-in as an unknown provider and isn't
    /// found by its domain; its setup and its attempts stay.</summary>
    internal static async Task<IResult> SetEnabled(
        string provider, bool enabled, SamlProviders registry, TimeProvider time, HttpContext context, ILogger logger)
    {
        var actor = Actor(context);
        for (var round = 0; round < ToggleRounds; round++)
        {
            var (refused, current) = await StoredAsync(provider, registry, context.RequestAborted);
            if (current is null)
                return refused!;
            if (current.Enabled == enabled)
                return Results.NoContent();

            var changed = current with { Enabled = enabled, UpdatedBy = actor, UpdatedAt = time.GetUtcNow().ToString("O") };
            if (await registry.Store!.UpdateAsync(changed, context.RequestAborted) is not null)
            {
                logger.LogInformation(
                    "SAML provider {Provider} turned {State} in the admin area by user {Admin}",
                    current.Id, enabled ? "on" : "off", AdminId(context));
                return Results.NoContent();
            }
        }
        return Changed();
    }

    /// <summary>Deletes a provider added here, and its record of attempts. The accounts made through it stay,
    /// with their provider identities, and can sign in another way.</summary>
    internal static async Task<IResult> Delete(
        string provider,
        SamlProviders registry,
        IAuthStackSamlAttemptStore attempts,
        HttpContext context,
        ILogger<LogCategory> logger)
    {
        var (refused, current) = await StoredAsync(provider, registry, context.RequestAborted);
        if (current is null)
            return refused!;

        if (!await registry.Store!.DeleteAsync(current.Id, context.RequestAborted))
            return Results.NotFound();

        logger.LogInformation("SAML provider {Provider} deleted in the admin area by user {Admin}", current.Id, AdminId(context));
        try
        {
            await attempts.DeleteAsync(current.Id, context.RequestAborted);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Could not delete the record of attempts of SAML provider {Provider}", current.Id);
        }
        return Results.NoContent();
    }

    /// <summary>The attempt a reference names, which the customer's IT admin quoted from the error screen.</summary>
    internal static async Task<IResult> FindAttempt(
        string provider,
        string reference,
        SamlProviders registry,
        IAuthStackSamlAttemptStore store,
        TimeProvider time,
        HttpContext context)
    {
        if (await registry.FindAnyAsync(provider, context.RequestAborted) is not { } samlProvider)
            return Results.NotFound();

        var explained = await ExplainAsync(samlProvider, store, time, context.RequestAborted);
        var found = explained.FirstOrDefault(e =>
            string.Equals(SamlAttemptRecord.ReferenceOf(e.Attempt.Id), reference.Trim(), StringComparison.Ordinal));
        return found is null ? Results.NotFound() : Results.Json(Attempt(found), AdminJson);
    }

    /// <summary>Why no provider can be added here, or null when one can.</summary>
    private static string? AddRefusal(SamlProviders registry, AuthStackOptions options)
    {
        if (registry.Store is null)
            return "The app's stores keep no SAML providers. The built-in stores do; a custom store set needs an " +
                   "IAuthStackSamlProviderStore registered.";
        if (string.IsNullOrWhiteSpace(options.Saml.SpEntityId))
            return "Set AuthStack:Saml:SpEntityId in the app's settings first: the URI that names the app to every " +
                   "IdP, which every provider added here takes.";
        return null;
    }

    /// <summary>The stored provider an id names, or the answer when there is none: 404 for no provider, 409
    /// for one of the settings, which is changed there.</summary>
    private static async Task<(IResult? Result, StoredSamlProvider? Provider)> StoredAsync(
        string id, SamlProviders registry, CancellationToken ct)
    {
        if (await registry.FindAnyAsync(id, ct) is not { } provider)
            return (Results.NotFound(), null);
        if (provider.Stored is null)
            return (Refused(StatusCodes.Status409Conflict, "from_settings",
                $"SAML provider '{provider.Id}' is in the app's settings (AuthStack:Providers:{provider.Id}), and is " +
                "changed there."), null);
        return (null, provider.Stored);
    }

    /// <summary>The form's fields on a provider, trimmed, and the defaults where a field is left out.</summary>
    private static StoredSamlProvider Apply(ProviderForm form, StoredSamlProvider provider) => provider with
    {
        Name = (form.Name ?? string.Empty).Trim(),
        Enabled = form.Enabled ?? provider.Enabled,
        MetadataUrl = Blank(form.MetadataUrl),
        IdpEntityId = Blank(form.IdpEntityId),
        SsoUrl = Blank(form.SsoUrl),
        IdpCertificate = Blank(form.IdpCertificate),
        EmailDomains = (form.EmailDomains ?? []).Select(d => d.Trim()).Where(d => d.Length > 0).ToList(),
        NameIdFormat = Blank(form.NameIdFormat) ?? "emailAddress",
        SignRequests = form.SignRequests ?? false,
        ForceAuthn = form.ForceAuthn ?? false,
        MetadataRefreshIntervalHours = form.MetadataRefreshIntervalHours ?? 12,
        HttpTimeoutSeconds = form.HttpTimeoutSeconds ?? 60,
    };

    /// <summary>A provider that passed its checks, as it is stored: its domains in the form addresses are
    /// compared in, once each, and its NameID format as the list of formats writes it.</summary>
    private static StoredSamlProvider Normalized(StoredSamlProvider provider) => provider with
    {
        EmailDomains = SamlEmailDomains.Of(provider.EmailDomains).Order(StringComparer.Ordinal).ToList(),
        NameIdFormat = SamlSettingsValidator.NameIdFormats.First(f => f.Equals(provider.NameIdFormat, StringComparison.OrdinalIgnoreCase)),
    };

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    /// <summary>Who made a change, as the admin area shows it with the provider: the admin's address, or
    /// their user id when the token names none.</summary>
    private static string Actor(HttpContext context) =>
        context.User.FindFirst("email")?.Value is { Length: > 0 } email ? email : AdminId(context);

    /// <summary>Who made a change, as the log names them: their user id, as every other admin action's line
    /// does. An address is personal data, and stays out of the log.</summary>
    private static string AdminId(HttpContext context) => context.User.FindFirst("sub")?.Value ?? "unknown";

    private static IResult Invalid(IReadOnlyList<SamlFieldError> errors) =>
        Results.Json(new
        {
            error = AuthStackErrorCodes.ValidationError,
            message = errors[0].Message,
            errors = errors.Select(e => new { field = e.Field is null ? null : FieldNames.ConvertName(e.Field), message = e.Message }),
        }, AdminJson, statusCode: StatusCodes.Status400BadRequest);

    private static IResult Changed() =>
        Refused(StatusCodes.Status409Conflict, "changed",
            "The provider was changed meanwhile, here or on another of the app's instances. Open it again, and make your change on what it is now.");

    private static IResult Refused(int status, string code, string message) =>
        Results.Json(new { error = code, message }, AdminJson, statusCode: status);

    /// <summary>A stored provider as the admin API shows it: all of it, since none of it is secret.</summary>
    private static object Record(StoredSamlProvider provider) => new
    {
        id = provider.Id,
        name = provider.Name,
        enabled = provider.Enabled,
        version = provider.Version,
        metadataUrl = provider.MetadataUrl,
        idpEntityId = provider.IdpEntityId,
        ssoUrl = provider.SsoUrl,
        idpCertificate = provider.IdpCertificate,
        emailDomains = provider.EmailDomains,
        nameIdFormat = provider.NameIdFormat,
        signRequests = provider.SignRequests,
        forceAuthn = provider.ForceAuthn,
        metadataRefreshIntervalHours = provider.MetadataRefreshIntervalHours,
        httpTimeoutSeconds = provider.HttpTimeoutSeconds,
        createdBy = provider.CreatedBy,
        createdAt = provider.CreatedAt,
        updatedBy = provider.UpdatedBy,
        updatedAt = provider.UpdatedAt,
    };

    private static string MetadataUrl(AuthStackSite site, string prefix, string providerId) =>
        $"{site.BackendUrl}{RoutePath.Of(prefix, $"saml/{providerId}/metadata")}";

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
