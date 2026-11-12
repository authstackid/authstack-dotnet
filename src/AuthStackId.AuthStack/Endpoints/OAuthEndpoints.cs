using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Providers.Oidc;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static AuthStackId.AuthStack.Endpoints.AuthCookies;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The OAuth and OpenID Connect sign-in: <c>/oauth/login</c> sends the browser to the
/// provider, <c>/oauth/callback</c> takes it back, and <c>/oauth/ext-connect</c> starts a browser
/// extension's sign-in.</summary>
internal static class OAuthEndpoints
{
    // oauth is the RouteGroupBuilder already scoped to {prefix}/oauth.
    internal static void MapOAuthRoutes(RouteGroupBuilder oauth, string prefix, IServiceProvider services)
    {
        // GET /oauth/login?provider=google|microsoft|github
        // Reached by a navigation, so a request it can't serve redirects to the frontend with
        // ?error= rather than answering a body. The parameter is nullable so that this handler, and
        // not the framework's bodyless 400, decides what a missing one gets.
        oauth.MapGet("login", async (
            string? provider,
            IEnumerable<IAuthStackOAuthProvider> providers,
            IAuthService auth,
            IAuthStackStateStore authStates,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (string.IsNullOrWhiteSpace(provider))
                return Results.Redirect(FrontendCallback.Failure(options.Value, AuthStackErrorCodes.ValidationError));

            // The name is not passed on: it came from the request.
            var oauthProvider = GetProvider(providers, provider);
            if (oauthProvider is null)
                return Results.Redirect(FrontendCallback.Failure(options.Value, AuthStackErrorCodes.ProviderUnknown));

            return await RedirectToProviderAsync(
                oauthProvider, provider, extension: null, auth, authStates, options.Value, context, prefix, logger);
        });

        // GET /oauth/callback?code=...&state=... — or ?error=...&state=... when the sign-in didn't
        // happen at the provider. All three are nullable so that every request, a cancelled sign-in
        // included, gets this handler's redirect rather than the framework's bodyless 400.
        oauth.MapGet("callback", async (
            string? code,
            string? state,
            string? error,
            IEnumerable<IAuthStackOAuthProvider> providers,
            IAuthService auth,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackStateStore authStates,
            IAuthStackHooks hooks,
            IAuthStackStatsStore stats,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            // The one failure with no provider to name and no extension redirect URI to send it to:
            // the state token is what would have told us both. So it goes to the frontend even for
            // an extension's sign-in.
            if (string.IsNullOrEmpty(state))
            {
                logger.LogWarning("Callback without a state token");
                return Results.Redirect(FrontendCallback.Failure(options.Value, AuthStackErrorCodes.TokenInvalid));
            }

            StateTokenPayload payload;
            try { payload = auth.ValidateStateToken(state); }
            catch (InvalidOperationException ex)
            {
                // Its message names the validation that failed, so it stays in the log.
                logger.LogWarning("Callback state token rejected: {Reason}", ex.Message);
                return Results.Redirect(FrontendCallback.Failure(options.Value, AuthStackErrorCodes.TokenInvalid));
            }

            // Every failure below redirects rather than answering a body, because this endpoint is
            // reached by a top-level browser navigation and a body renders as raw text on the API
            // origin. An extension's sign-in fails to the extension's own redirect URI, where it is
            // waiting for the result, rather than to the app's frontend.
            IResult Fail(string failureCode, string? providerName = null) =>
                Results.Redirect(payload.Extension is { } extension
                    ? BuildExtensionFailureUri(extension, failureCode, providerName)
                    : FrontendCallback.Failure(options.Value, failureCode, providerName));

            // Enforce single-use before any external calls: a valid JWT signature is not enough —
            // the same signed token could be replayed within its 5-min window if not consumed here.
            if (!await authStates.TryMarkStateJtiConsumedAsync(payload.Nonce))
                return Fail(AuthStackErrorCodes.StateReplayed);

            // Verify the CSRF binding: the raw cookie value must hash to the value embedded in the JWT.
            // This prevents login-CSRF — an attacker who injects their own state into the victim's
            // browser cannot produce a cookie that matches the hash in the signed JWT.
            var csrfCookieValue = context.Request.Cookies[CsrfCookieName(options.Value, payload.Nonce)];
            if (string.IsNullOrEmpty(csrfCookieValue) || string.IsNullOrEmpty(payload.CsrfHash))
                return Fail(AuthStackErrorCodes.CsrfMissing);
            if (!string.Equals(HashCsrfToken(csrfCookieValue), payload.CsrfHash, StringComparison.Ordinal))
                return Fail(AuthStackErrorCodes.CsrfInvalid);
            // Delete the CSRF cookie — it's single-use and bound to this state JWT only.
            DeleteCsrfCookie(context, options.Value, payload.Nonce, prefix);

            var oauthProvider = GetProvider(providers, payload.Provider);
            if (oauthProvider is null)
            {
                logger.LogWarning(
                    "Callback named provider {Provider}, which is not registered", payload.Provider);
                // The name is not passed on: it came from the request, and an unregistered provider
                // is not one the frontend could offer as an alternative anyway.
                return Fail(AuthStackErrorCodes.ProviderUnknown);
            }

            // The id as the provider itself spells it. payload.Provider carries whatever casing the
            // ?provider= query used, and GetProvider matched it case-insensitively — but the options
            // dictionary and the Identities map are both keyed exactly, so looking either up with
            // the request's casing would silently miss.
            var providerId = oauthProvider.Name;

            // Retrieve the PKCE verifier that /login or /ext-connect stored under the state JWT
            // nonce. Single-use, like the nonce itself.
            var loginEntry = await authStates.GetAsync(payload.Nonce);
            var codeVerifier = loginEntry?.CodeVerifier;
            await authStates.DeleteAsync(payload.Nonce);

            // The provider sends error in place of code when the sign-in didn't happen there
            // (RFC 6749 §4.1.2.1). access_denied is the person cancelling, or the provider refusing;
            // anything else is the provider's own trouble.
            if (!string.IsNullOrEmpty(error))
            {
                logger.LogInformation(
                    "Provider {Provider} returned error {ProviderError} to the callback", providerId, error);
                return Fail(
                    error == "access_denied" ? AuthStackErrorCodes.ProviderDenied : AuthStackErrorCodes.ProviderError,
                    providerId);
            }
            if (string.IsNullOrEmpty(code))
            {
                logger.LogWarning("Provider {Provider} returned to the callback with no code", providerId);
                return Fail(AuthStackErrorCodes.ProviderError, providerId);
            }

            AuthStackUserInfo userInfo;
            try
            {
                userInfo = await oauthProvider.ExchangeCodeAsync(code, BuildCallbackUri(options.Value, prefix), payload.OidcNonce, codeVerifier);
                // The provider proved the address; the configuration decides whether that proof is
                // one this deployment accepts. Inside the try so both refusals leave the same way.
                EmailTrustPolicy.Enforce(providerId, options.Value, userInfo.VerifiedBy);
            }
            catch (EmailVerificationException ex)
            {
                // The reason names the claim, tenant or API check that failed, so it stays in the
                // log. Returning it would tell an attacker which door to try next.
                logger.LogWarning(
                    "Refused sign-in for provider {Provider}: {Reason}", ex.Provider, ex.Reason);
                // A message means the provider named something the person can act on, so the two
                // cases are different screens: one offers a retry, the other only the alternatives.
                return Fail(
                    ex.UserMessage is null
                        ? AuthStackErrorCodes.EmailUnverified
                        : AuthStackErrorCodes.EmailUnverifiedActionRequired,
                    providerId);
            }
            catch (InvalidOperationException ex)
            {
                // Covers a rejected id_token, a missing claim, and the provider's own error
                // responses. The message names our internals, so it stays in the log.
                logger.LogWarning(ex, "Code exchange failed for provider {Provider}", providerId);
                return Fail(AuthStackErrorCodes.ProviderError, providerId);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "OAuth provider error during code exchange for provider {Provider}", providerId);
                return Fail(AuthStackErrorCodes.ProviderError, providerId);
            }

            // A provider's name for the person is theirs to choose and not bounded by anything of ours.
            userInfo = userInfo with { Name = AuthStackLimits.Clamp(userInfo.Name, AuthStackLimits.NameLength) };

            var existingUser = await users.GetByEmailAsync(userInfo.Email);

            // Extension flow: auto-create new users (extensions need tokens immediately)
            if (payload.Extension is { } extension)
            {
                AuthStackUser extUser;
                bool extIsNew;
                if (existingUser is not null)
                {
                    if (existingUser.LockedAt is not null)
                        return Fail(AuthStackErrorCodes.UserLocked, providerId);

                    extUser = existingUser;
                    extIsNew = false;
                    extUser.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                    RecordIdentity(logger, extUser, providerId, userInfo.Subject);
                    await users.RecordSignInAsync(extUser);
                }
                else
                {
                    extUser = NewUser(userInfo, providerId);
                    try { await users.CreateAsync(extUser); extIsNew = true; }
                    catch (InvalidOperationException)
                    {
                        // Race: a concurrent sign-in created the account first. It is the same
                        // verified address, so record against the row that won.
                        extUser = (await users.GetByEmailAsync(userInfo.Email))!;
                        if (extUser.LockedAt is not null)
                            return Fail(AuthStackErrorCodes.UserLocked, providerId);
                        extIsNew = false;
                        RecordIdentity(logger, extUser, providerId, userInfo.Subject);
                        await users.RecordSignInAsync(extUser);
                    }
                }

                var extResult = await hooks.OnSignedInAsync(extUser, providerId, extIsNew);
                await SignInStatsRecorder.RecordAsync(stats, extUser.UserId, extIsNew, logger);
                var extSessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(extUser.UserId, extSessionId, providerId, DateTimeOffset.UtcNow.ToString("O"));

                // The nonce goes only to the extension's redirect URI, and the sign-in is stored under
                // a key only the holder of the extension's verifier can derive from it. Whoever started
                // this sign-in in someone else's browser holds a verifier, but never sees the nonce.
                var extNonce = auth.CreateRefreshToken();
                var exchangeKey = ExtensionExchange.StoreKey(extNonce, extension.Challenge);
                await authStates.CreateAsync(exchangeKey);
                await authStates.CompleteAsync(exchangeKey, extUser.UserId, extSessionId, HookRedirect.Of(extResult, options.Value, logger));
                // The nonce is a secret, so this redirect is one that logs nothing (SecretRedirect).
                return new SecretRedirect(QueryHelpers.AddQueryString(extension.RedirectUri, "nonce", extNonce));
            }

            // Web flow: one-time nonce exchange — tokens are never placed in the browser URL.
            var nonce = auth.CreateRefreshToken();

            if (existingUser is not null)
            {
                if (existingUser.LockedAt is not null)
                    return Fail(AuthStackErrorCodes.UserLocked, providerId);

                await authStates.CreateAsync(nonce); // no codeVerifier — PKCE was already used above

                // Returning user — sign in directly.
                existingUser.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                RecordIdentity(logger, existingUser, providerId, userInfo.Subject);
                await users.RecordSignInAsync(existingUser);

                var hookResult = await hooks.OnSignedInAsync(existingUser, providerId, isNew: false);
                await SignInStatsRecorder.RecordAsync(stats, existingUser.UserId, isNew: false, logger);
                var sessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(existingUser.UserId, sessionId, providerId, DateTimeOffset.UtcNow.ToString("O"));
                await authStates.CompleteAsync(nonce, existingUser.UserId, sessionId, HookRedirect.Of(hookResult, options.Value, logger));
            }
            else
            {
                // New user — store the verified identity and wait for registration confirmation.
                // The whole AuthStackUserInfo travels, so the basis and subject reach the user
                // record rather than being lost between here and /register. It is kept under a key
                // only this browser can derive, from the nonce and a secret in its own cookie: the
                // nonce goes to the frontend in a URL, which can leak (RegistrationBinding).
                var binding = auth.CreateRefreshToken();
                var key = RegistrationBinding.StoreKey(nonce, binding);
                await authStates.CreateAsync(key);
                await authStates.PendAsync(key, providerId, userInfo);
                AppendRegistrationCookie(context, options.Value, binding, prefix);
            }

            return new SecretRedirect(FrontendCallback.Success(options.Value, nonce));
        });

        // Extension flow endpoints — only registered when Extension flow is enabled
        var flows = services.GetRequiredService<IOptions<AuthStackOptions>>().Value.Flows;
        if (flows.HasFlag(AuthFlows.Extension))
        {
            // GET /oauth/ext-connect?provider=&state=<S256 challenge>&redirect_uri=
            // A browser extension opens this with chrome.identity.launchWebAuthFlow (browser.identity
            // in Firefox). The state is the extension's PKCE challenge, never a store key, and the
            // result goes only to a configured redirect URI: someone who sends a person here with a
            // challenge of their own still never receives that person's sign-in.
            oauth.MapGet("ext-connect", async (
                string? provider,
                string? state,
                [FromQuery(Name = "redirect_uri")] string? redirectUri,
                IEnumerable<IAuthStackOAuthProvider> providers,
                IAuthService auth,
                IAuthStackStateStore authStates,
                IOptions<AuthStackOptions> options,
                HttpContext context,
                ILogger<AuthService> logger) =>
            {
                // Bodies, not redirects, unlike /oauth/login: until the redirect URI is checked there
                // is nowhere safe to send the browser, and the extension reads launchWebAuthFlow's
                // failure either way.
                if (string.IsNullOrEmpty(state) || !ExtensionExchange.IsChallenge(state))
                    return ContractResults.Error(
                        StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError,
                        "state must be the S256 challenge of a PKCE code verifier: 43 base64url characters.");

                // Exact match only. A URI that isn't listed is refused, never redirected to: it is
                // whatever the link's author wrote.
                if (string.IsNullOrEmpty(redirectUri)
                    || !options.Value.ExtensionRedirectUris.Contains(redirectUri, StringComparer.Ordinal))
                    return ContractResults.Error(
                        StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError,
                        "redirect_uri must be one of the configured ExtensionRedirectUris, exactly.");

                var oauthProvider = string.IsNullOrEmpty(provider) ? null : GetProvider(providers, provider);
                if (oauthProvider is null)
                    return ContractResults.Error(
                        StatusCodes.Status400BadRequest, AuthStackErrorCodes.ProviderUnknown,
                        $"Unknown provider '{provider}'.");

                return await RedirectToProviderAsync(
                    oauthProvider, oauthProvider.Name, new ExtensionRequest(state, redirectUri),
                    auth, authStates, options.Value, context, prefix, logger);
            });
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static IAuthStackOAuthProvider? GetProvider(IEnumerable<IAuthStackOAuthProvider> providers, string name) =>
        providers.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Sends the browser to the provider to sign in, for /oauth/login and /oauth/ext-connect.</summary>
    /// <remarks>
    /// <para>
    /// Binds the state JWT to a per-login CSRF token: the raw token in an HttpOnly cookie, its SHA-256
    /// hash in the signed JWT. /callback verifies they match, preventing login-CSRF where an attacker
    /// injects their own state into the victim's browser.
    /// </para>
    /// <para>
    /// Carries a per-login OIDC nonce in the signed state JWT so /callback can verify the id_token
    /// nonce claim; non-OIDC providers (GitHub) ignore it. Keeps the PKCE verifier under the state JWT
    /// nonce for /callback, and sends the provider only its challenge.
    /// </para>
    /// </remarks>
    /// <param name="provider">The provider id the state JWT names.</param>
    /// <param name="extension">What the extension sent, for an extension's sign-in; null for the web flow.</param>
    private static async Task<IResult> RedirectToProviderAsync(
        IAuthStackOAuthProvider oauthProvider,
        string provider,
        ExtensionRequest? extension,
        IAuthService auth,
        IAuthStackStateStore authStates,
        AuthStackOptions options,
        HttpContext context,
        string prefix,
        ILogger logger)
    {
        var csrfToken = GenerateCsrfToken();
        var oidcNonce = GenerateOidcNonce();
        var (state, stateNonce) = auth.CreateStateToken(
            provider, extension, csrfHash: HashCsrfToken(csrfToken), oidcNonce: oidcNonce);

        // Named after this sign-in's state, so a second sign-in started in the same browser, in
        // another tab, has a cookie of its own and does not overwrite this one's.
        AppendCsrfCookie(context, options, csrfToken, stateNonce, prefix);

        var (codeVerifier, codeChallenge) = PkceHelper.Generate();
        await authStates.CreateAsync(stateNonce, codeVerifier);

        var callbackUri = BuildCallbackUri(options, prefix);
        string authorizationUrl;
        try
        {
            authorizationUrl = oauthProvider.BuildAuthorizationUrl(callbackUri, state, oidcNonce, codeChallenge);
        }
        catch (Exception ex)
        {
            // An OpenID Connect provider's discovery document is fetched when the first person
            // signs in, and the fetch can fail. Nothing the person did, so they get the same
            // redirect as a failed code exchange, to where the sign-in was to end. The state saved
            // above expires on its own, and the cookie bound to it is no use.
            logger.LogWarning(ex, "Could not start a sign-in with provider {Provider}", oauthProvider.Name);
            DeleteCsrfCookie(context, options, stateNonce, prefix);
            return Results.Redirect(extension is null
                ? FrontendCallback.Failure(options, AuthStackErrorCodes.ProviderError, oauthProvider.Name)
                : BuildExtensionFailureUri(extension, AuthStackErrorCodes.ProviderError, oauthProvider.Name));
        }

        return Results.Redirect(authorizationUrl);
    }

    // Outbound URLs come from configuration only, never the request's Host header, which whoever
    // sends the request controls. Startup refuses a setup that leaves either base empty where it is
    // needed (AuthStackOptionsValidator, BackendUrlValidator). FrontendCallback builds the
    // frontend's.

    // Must match the actual route: /{prefix}/oauth/callback (the oauth sub-group sits between prefix and callback)
    private static string BuildCallbackUri(AuthStackOptions options, string prefix) =>
        $"{options.BackendUrl}{RoutePath.Of(prefix, "oauth/callback")}";

    /// <summary>Builds the URL that reports a failed extension sign-in: the extension's own redirect
    /// URI, carrying the same <c>error</c> and <c>provider</c> as the frontend's failure URL.</summary>
    /// <remarks>
    /// The redirect URI is the one the extension sent to ext-connect, or the one in the signed state
    /// token, which holds only a URI that ext-connect checked against
    /// <see cref="AuthStackOptions.ExtensionRedirectUris"/>, so this is no open redirect either.
    /// </remarks>
    private static string BuildExtensionFailureUri(ExtensionRequest extension, string code, string? provider) =>
        QueryHelpers.AddQueryString(extension.RedirectUri, FrontendCallback.FailureQuery(code, provider));

    private static AuthStackUser NewUser(AuthStackUserInfo info, string provider)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var user = new AuthStackUser
        {
            UserId = Guid.NewGuid().ToString("N"),
            Email = info.Email,
            Name = info.Name,
            CreatedAt = now,
            LastLoginAt = now
        };

        // First sign-in, so this can never be an anomaly — there is nothing recorded to disagree
        // with. The return value is meaningless here and deliberately ignored.
        ProviderIdentityRecorder.Record(user, provider, info.Subject);
        return user;
    }

    /// <summary>Records the provider identity behind this sign-in and logs a disagreement with what
    /// was recorded before. Never refuses — see <see cref="ProviderIdentityRecorder"/>.</summary>
    private static void RecordIdentity(ILogger logger, AuthStackUser user, string provider, string subject)
    {
        if (!ProviderIdentityRecorder.Record(user, provider, subject))
            return;

        logger.LogWarning(
            "Provider identity changed for user {UserId} on {Provider} — the address is verified, but " +
            "by a different provider account than before. Either the account was recreated there, or " +
            "the address has changed hands.",
            user.UserId, provider);
    }

    // ── CSRF helpers ──────────────────────────────────────────────────────────

    // Base64url-encoded 16 random bytes — sent to OIDC providers as the nonce param and verified
    // against the id_token nonce claim on return to prevent token replay (OIDC core §3.1.2.1).
    private static string GenerateOidcNonce() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(16))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');

    // Base64url-encoded 32 random bytes — unpredictable enough to serve as a CSRF binding token.
    private static string GenerateCsrfToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');

    // SHA-256 hex of the raw token — what gets embedded in the signed JWT (not the raw value itself).
    private static string HashCsrfToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
}
