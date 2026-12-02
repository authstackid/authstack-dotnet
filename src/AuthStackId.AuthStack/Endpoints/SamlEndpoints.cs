using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static AuthStackId.AuthStack.Endpoints.AuthCookies;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>SAML 2.0 sign-in: <c>/saml/{provider}/login</c> sends the browser to the IdP with an
/// AuthnRequest, <c>/saml/{provider}/callback</c> takes the IdP's response,
/// <c>/saml/{provider}/metadata</c> is the SP metadata the IdP imports, and <c>/saml/discover</c> finds the
/// provider of an address's domain, for sign-in by address.</summary>
/// <remarks>
/// <para>
/// The response is tied to the browser that started the sign-in by the AuthnRequest's id, which comes
/// back as <c>InResponseTo</c> inside the signed response and names the stored request, and by a CSRF
/// cookie named after that id. No RelayState is sent: SAML limits it to 80 bytes.
/// </para>
/// <para>
/// A response nobody asked for, from a tile in the IdP's dashboard, signs no one in: the callback starts a
/// sign-in from the app instead, which the IdP answers at once since the person has a session there.
/// Signed in straight from it, anyone with an account at the same IdP could have their own response
/// posted from a victim's browser (login CSRF).
/// </para>
/// </remarks>
internal static class SamlEndpoints
{
    /// <summary>The logger category of the SAML routes.</summary>
    internal const string LogCategory = "AuthStackId.AuthStack.Saml";

    /// <summary>The id and the type <c>/providers</c> lists sign-in by address under, once any SAML provider
    /// is on: the sign-in component's "Sign in with SSO".</summary>
    internal const string SsoId = "sso";

    /// <summary>How many restarts in a row an unrequested response may follow before the callback takes
    /// the IdP to be ignoring the app's requests. An IdP that does goes round within seconds; a person
    /// who gave up at a prompt the restart led to and clicks the tile again, or who opened the tile
    /// twice, follows one restart, not three.</summary>
    internal const int RestartsBeforeLoop = 3;

    // saml is the RouteGroupBuilder already scoped to {prefix}/saml.
    internal static void MapSamlRoutes(RouteGroupBuilder saml, string prefix)
    {
        // POST /saml/discover — "Sign in with SSO": the person types their address, and its domain picks the
        // provider, whose login the component then opens. A POST keeps the address out of request logs. It
        // says only whether a domain has single sign-on, a fact about a company, not about a person. One
        // segment, so no provider's routes, which have two, can be taken for it.
        saml.MapPost("discover", async (JsonBody<SamlDiscoverRequest> json, SamlProviders providers, HttpContext context) =>
        {
            if (json.Failed)
                return json.Error;
            if (!SignInEmail.TryNormalize(json.Value.Email, out var email)
                || SamlEmailDomains.DomainOf(email) is not { } domain)
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.InvalidEmail, "A valid email address is required.");

            return await providers.FindByDomainAsync(domain, context.RequestAborted) is { } provider
                ? ContractResults.Ok(new { provider = provider.Id })
                : ContractResults.Error(
                    StatusCodes.Status404NotFound, AuthStackErrorCodes.SsoNotFound,
                    "No single sign-on is set up for this address's domain.");
        });

        // GET /saml/{provider}/login — a navigation, so a request it can't serve redirects to the frontend
        // with ?error= rather than answering a body.
        saml.MapGet("{provider}/login", async (
            string provider,
            SamlProviders providers,
            IAuthStackStateStore states,
            SamlAttemptRecord record,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILoggerFactory loggers) =>
        {
            var logger = loggers.CreateLogger(LogCategory);
            if (AuthStackSite.For(context, options.Value, logger) is not { } site)
                return NotOnASite();

            // The name is not passed on: it came from the request.
            if (await providers.FindAsync(provider, context.RequestAborted) is not { } samlProvider)
                return Results.Redirect(FrontendCallback.Failure(options.Value, site, AuthStackErrorCodes.ProviderUnknown));

            var callbackUrl = CallbackUrl(site, prefix, samlProvider.Id);
            SamlIdp idp;
            try
            {
                idp = await samlProvider.GetIdpAsync(context.RequestAborted);
            }
            catch (SamlMetadataException)
            {
                // Logged where it was fetched. Nothing the person did, as when a discovery document fails.
                await record.AnswerAsync(
                    samlProvider.Id, callbackUrl, SamlOutcomes.MetadataUnavailable, null, new SamlFacts(), context.RequestAborted);
                return Results.Redirect(FrontendCallback.Failure(
                    options.Value, site, AuthStackErrorCodes.ProviderError, samlProvider.Id));
            }

            // The id carries the attempt's slot in the record, and a random token (SamlAttemptRecord).
            var requestId = await record.StartAsync(samlProvider.Id, callbackUrl, context.RequestAborted);
            var csrfToken = SecretTokens.New();
            await states.SaveSamlRequestAsync(
                requestId, new PendingSamlRequest(samlProvider.Id, SecretTokens.Sha256Hex(csrfToken)));
            AppendSamlCsrfCookie(context, options.Value, csrfToken, requestId, prefix, samlProvider.Id);

            var signInUrl = samlProvider.BuildSignInUrl(idp, requestId, callbackUrl);
            logger.LogDebug("SAML AuthnRequest {RequestId} built for provider {Provider}", requestId, samlProvider.Id);
            return Results.Redirect(signInUrl);
        });

        // POST /saml/{provider}/callback — the IdP posts the browser here with a form, so every failure
        // redirects to the frontend with ?error=, and a setup mistake with &reason= too. The form is read
        // by hand: bound as a parameter, ASP.NET would ask for an antiforgery token no IdP sends.
        saml.MapPost("{provider}/callback", async (
            string provider,
            SamlProviders providers,
            IAuthService auth,
            IAuthStackStateStore states,
            SignInService signIn,
            SamlAttemptRecord record,
            IOptions<AuthStackOptions> options,
            TimeProvider time,
            HttpContext context,
            ILoggerFactory loggers) =>
        {
            var logger = loggers.CreateLogger(LogCategory);
            var opts = options.Value;
            if (AuthStackSite.For(context, opts, logger) is not { } site)
                return NotOnASite();

            // An unknown provider has no ring in the record: a name from the request makes none.
            if (await providers.FindAsync(provider, context.RequestAborted) is not { } samlProvider)
            {
                logger.LogWarning("SAML callback for provider {Provider}, which is not configured", provider);
                return Results.Redirect(FrontendCallback.Failure(opts, site, AuthStackErrorCodes.ProviderUnknown));
            }
            var id = samlProvider.Id;
            var callbackUrl = CallbackUrl(site, prefix, id);

            // What the response said, for the record of attempts; filled in as the callback reads it.
            var facts = new SamlFacts();

            // A restart leaves a marker that counts the restarts in a row. A response that names its
            // request, or any failure, ends the run and the marker goes; a restart below counts one more.
            var restarts = SamlRestartsInARow(context, opts);
            void EndRestarts()
            {
                if (restarts == 0)
                    return;
                DeleteSamlRestartCookie(context, opts, prefix, id);
                restarts = 0;
            }

            // Every refusal is recorded. A setup mistake's redirect carries the attempt's reference, which
            // the customer's IT admin can quote to the app's admin, who finds the attempt by it.
            async Task<IResult> FailAsync(string code, string? reason = null, string? outcome = null)
            {
                EndRestarts();
                var reference = await record.AnswerAsync(id, callbackUrl, outcome ?? code, reason, facts, context.RequestAborted);
                return Results.Redirect(FrontendCallback.Failure(
                    opts, site, code, id, reason, code == AuthStackErrorCodes.ProviderSetupError ? reference : null));
            }

            string? encoded = null;
            if (context.Request.HasFormContentType)
            {
                try
                {
                    var form = await context.Request.ReadFormAsync(context.RequestAborted);
                    encoded = form["SAMLResponse"].FirstOrDefault();
                }
                catch (InvalidDataException ex)
                {
                    logger.LogWarning("SAML callback for provider {Provider} with an unreadable form: {Error}", id, ex.Message);
                    return await FailAsync(AuthStackErrorCodes.TokenInvalid);
                }
            }

            SamlIdp idp;
            try
            {
                idp = await samlProvider.GetIdpAsync(context.RequestAborted);
            }
            catch (SamlMetadataException)
            {
                return await FailAsync(AuthStackErrorCodes.ProviderError, outcome: SamlOutcomes.MetadataUnavailable);
            }

            SamlReadResult read;
            try
            {
                read = new SamlResponseReader(logger, time).Read(encoded, samlProvider, idp, callbackUrl);
            }
            catch (Exception ex)
            {
                // The reader refuses what it knows to refuse; anything else it meets in what the sender wrote
                // is refused too, since this route is a navigation and must end in a redirect.
                logger.LogError(ex, "SAML response for provider {Provider} could not be read", id);
                return await FailAsync(AuthStackErrorCodes.TokenInvalid);
            }
            facts = read.Facts;
            if (read is not { Assertion: { } assertion })
                return await FailAsync(read.Error ?? AuthStackErrorCodes.TokenInvalid, read.Reason);

            // A response nobody asked for: a tile click in the IdP's dashboard. Nothing from it is used.
            if (assertion.InResponseTo is not { } requestId)
            {
                if (restarts >= RestartsBeforeLoop)
                {
                    logger.LogWarning(
                        "SAML IdP for provider {Provider} answered {Restarts} restarted sign-ins in a row without " +
                        "InResponseTo: it ignores the app's requests, as an IdP set for IdP-initiated sign-in only " +
                        "does. Set it to answer AuthnRequests",
                        id, restarts);
                    return await FailAsync(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Request);
                }
                logger.LogInformation("Unrequested SAML response for provider {Provider}, restarted as a sign-in from the app", id);
                await record.AnswerAsync(id, callbackUrl, SamlOutcomes.Restarted, null, facts, context.RequestAborted);
                AppendSamlRestartCookie(context, opts, prefix, id, restarts + 1);
                return Results.Redirect(LoginUrl(site, prefix, id));
            }
            EndRestarts();

            // Single use, before anything else is done with it: a second response to the same request finds
            // nothing.
            var pending = await states.TakeSamlRequestAsync(requestId);
            if (pending is null || !pending.Provider.Equals(id, StringComparison.OrdinalIgnoreCase))
            {
                logger.LogWarning(
                    "SAML response for provider {Provider} answers a request that isn't pending: expired, answered " +
                    "already, or another provider's",
                    id);
                return await FailAsync(AuthStackErrorCodes.StateReplayed);
            }

            var csrfToken = context.Request.Cookies[CsrfCookieName(opts, requestId)];
            DeleteSamlCsrfCookie(context, opts, requestId, prefix, id);
            if (string.IsNullOrEmpty(csrfToken))
            {
                logger.LogWarning(
                    "SAML callback for provider {Provider} without the CSRF cookie of its request. The site must be " +
                    "served over HTTPS, and the sign-in must start on the host the callback is on",
                    id);
                return await FailAsync(AuthStackErrorCodes.CsrfMissing);
            }
            if (!string.Equals(SecretTokens.Sha256Hex(csrfToken), pending.CsrfHash, StringComparison.Ordinal))
            {
                logger.LogWarning("SAML callback for provider {Provider} with a CSRF cookie that doesn't match its request", id);
                return await FailAsync(AuthStackErrorCodes.CsrfInvalid);
            }

            if (SamlPerson.From(assertion, out var problem) is not { } person)
            {
                logger.LogWarning("SAML response for provider {Provider} names no address: {Problem}", id, problem);
                return await FailAsync(AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.NameId);
            }

            var domain = SamlEmailDomains.DomainOf(person.Email);
            facts = facts with { EmailDomain = domain };
            if (domain is null || !samlProvider.EmailDomains.Contains(domain))
            {
                logger.LogWarning(
                    "SAML response for provider {Provider} names an address in {Domain}, which isn't in its " +
                    "EmailDomains",
                    id, domain ?? "(no domain)");
                return await FailAsync(AuthStackErrorCodes.EmailUnverified);
            }

            var identity = new AuthStackUserInfo(
                person.Email,
                AuthStackLimits.Clamp(person.Name, AuthStackLimits.NameLength),
                EmailVerification.IdpAsserted,
                person.Subject);
            try
            {
                EmailTrustPolicy.Enforce(id, opts, identity.VerifiedBy);
            }
            catch (EmailVerificationException ex)
            {
                logger.LogWarning("Refused sign-in for provider {Provider}: {Reason}", ex.Provider, ex.Reason);
                return await FailAsync(AuthStackErrorCodes.EmailUnverified);
            }

            var end = await WebSignIn.FinishAsync(identity, id, signIn, auth, states, opts, site, context, prefix);
            await record.AnswerAsync(id, callbackUrl, end.Outcome, null, facts with { UserId = end.UserId }, context.RequestAborted);
            return end.Result;
        }).DisableAntiforgery();

        // GET /saml/{provider}/metadata — the SP metadata the IdP's admin imports. Not a sign-in
        // navigation, so an unknown provider is a 404 body. Served for a provider that is off too: its IdP's
        // admin imports it before the provider is turned on.
        saml.MapGet("{provider}/metadata", async (
            string provider,
            SamlProviders providers,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            if (await providers.FindAnyAsync(provider, context.RequestAborted) is not { } samlProvider)
                return ContractResults.Error(
                    StatusCodes.Status404NotFound, AuthStackErrorCodes.ProviderUnknown,
                    $"No SAML provider named '{provider}'.");

            var callbacks = AuthStackSite.All(options.Value)
                .Select(site => CallbackUrl(site, prefix, samlProvider.Id))
                .ToList();
            return Results.Content(samlProvider.BuildSpMetadata(callbacks), "application/samlmetadata+xml");
        });
    }

    /// <summary>A site's callback for a SAML provider, the assertion consumer service URL: built from the
    /// site's configured address, never the request's Host.</summary>
    internal static string CallbackUrl(AuthStackSite site, string prefix, string providerId) =>
        $"{site.BackendUrl}{SamlCallbackPath(prefix, providerId)}";

    /// <summary>A site's route that starts a SAML provider's sign-in.</summary>
    internal static string LoginUrl(AuthStackSite site, string prefix, string providerId) =>
        $"{site.BackendUrl}{RoutePath.Of(prefix, $"saml/{providerId}/login")}";

    private static IResult NotOnASite() =>
        ContractResults.Error(
            StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError,
            "This address is not one of the app's sites, so no sign-in starts or ends here.");
}
