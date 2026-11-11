using System.Security.Claims;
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
using RegisterRequest = AuthStackId.AuthStack.Models.RegisterRequest;
// MagicLinkEndpoints lives in the same namespace — no extra using needed.

namespace AuthStackId.AuthStack.Endpoints;

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapOAuthRoutes(
        this IEndpointRouteBuilder app,
        string prefix = "authstack")
    {
        var group = app.MapGroup(prefix);

        // OAuth sub-group isolates provider-redirected routes from flow-agnostic routes
        // (exchange, register, refresh, logout) so SAML and magic-link can sit alongside without overlap.
        var oauth = group.MapGroup("oauth");

        // GET /providers — public; used by the authstack CLI and optionally by authstack-ui in dev mode.
        group.MapGet("providers", (
            IEnumerable<IAuthStackOAuthProvider> registered,
            IOptions<AuthStackOptions> options,
            IOptions<MagicLinkOptions> magicLink,
            IOptions<PasskeyOptions> passkeys) =>
        {
            // The providers /oauth/login can reach, which is the registered ones: a configured entry
            // that nothing registered (an id the library doesn't know, a type it can't build) has no
            // sign-in behind it, and a provider the app registered itself has no entry at all. The type
            // in lower case, as the contract lists it: configuration is read without regard to case, so
            // "OIDC" there is a working provider and must not go out as "OIDC". A provider with no entry
            // says nothing of its protocol, and speaks OAuth 2.0 at least.
            var configured = registered
                .Select(provider => new
                {
                    id = provider.Name,
                    type = options.Value.Providers.TryGetValue(provider.Name, out var entry) && entry.Type.Length > 0
                        ? entry.Type.ToLowerInvariant()
                        : "oauth"
                });

            if (magicLink.Value.IsConfigured)
                configured = configured.Append(new { id = "magic-link", type = "magic-link" });

            if (passkeys.Value.IsConfigured)
                configured = configured.Append(new { id = PasskeyEndpoints.ProviderName, type = PasskeyEndpoints.ProviderName });

            return ContractResults.Ok(configured);
        });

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

        // POST /refresh
        group.MapPost("refresh", async (
            IAuthStackSessionStore sessions,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            var opts = options.Value;
            var incomingSessionId = context.Request.Cookies[opts.RefreshCookieName];

            // The session id is the refresh cookie itself — a bearer secret for as long as the session
            // lives — so no log line carries it. A line that has to say which session it means gives
            // the fingerprint, the same eight characters the admin area shows for that session.
            // These two are for working out why a browser's refresh failed, so they sit at Debug:
            // Information is the default in production, and a refresh happens every few minutes for
            // every signed-in person.
            logger.LogDebug(
                "[refresh] RefreshCookieName={CookieName} Session={Session} SessionIdleMinutes={IdleMinutes} AbsoluteMinutes={AbsoluteMinutes}",
                opts.RefreshCookieName,
                string.IsNullOrEmpty(incomingSessionId) ? "<null>" : SecretFingerprint.Of(incomingSessionId),
                (object)opts.SessionIdleMinutes,
                (object?)opts.SessionAbsoluteMinutes);

            if (string.IsNullOrEmpty(incomingSessionId))
                return RefreshRefused(AuthStackErrorCodes.SignInRequired);

            var session = await sessions.GetAsync(incomingSessionId);
            logger.LogDebug(
                "[refresh] Session lookup: Found={Found} UserId={UserId} Provider={Provider} IsRotated={IsRotated} ExpiresAt={ExpiresAt} LoginAt={LoginAt}",
                session is not null,
                session?.UserId ?? "<null>",
                session?.Provider ?? "<null>",
                session?.IsRotated,
                session?.ExpiresAt ?? "<null>",
                session?.LoginAt ?? "<null>");
            if (session is null)
                return RefreshRefused(AuthStackErrorCodes.SignInRequired);

            // A rotated tombstone here means the old cookie was replayed after rotation. Within the
            // grace window this is most likely a crossed request (two tabs, or an app tab and a library
            // dashboard tab both refreshing) rather than theft, so it is forwarded to the session that
            // replaced it. Only outside the window — or past the hop cap, or a pre-upgrade tombstone with
            // no recorded successor — is it treated as theft (RFC 6819 §5.2.2.3).
            if (session.IsRotated)
                return await ForwardOrRevokeAsync(sessions, users, auth, opts, context, logger, session, prefix);

            var admission = await SessionAdmission.CheckAsync(
                session, opts, sessions, users, context.RequestServices.GetService<IAuthStackCredentialStore>(), logger, "refresh");
            if (admission.User is not { } user)
            {
                DeleteRefreshCookie(context, opts, prefix);
                return RefreshRefused(admission.RefusalCode!);
            }

            // The successor is made before the swap, not after it. The swap is what turns the old
            // session into a tombstone, and from that moment a crossed request follows the tombstone
            // to its successor: one that doesn't exist yet reads as theft, and every session the
            // user has is revoked. Made first, the successor is always there to be found. It is
            // known to nobody until the swap succeeds, so it is harmless in the meantime.
            // LoginAt is carried forward so the absolute cap anchors to the original sign-in, not the
            // rotation, and so is the passkey, so removing it still finds this session.
            var newSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(user.UserId, newSessionId, session.Provider, session.LoginAt, session.CredentialId);

            // Rotate: atomically claim the session via CAS, recording the successor in the same
            // conditional write. A false return means a concurrent /refresh request already rotated
            // this session: its successor is the one to forward to, the same way a direct replay would
            // be, and ours, which nobody holds, is deleted.
            if (!await sessions.MarkRotatedAsync(incomingSessionId, newSessionId))
            {
                logger.LogInformation("[refresh] concurrent_rotation_lost UserId={UserId} — another request won the CAS, forwarding to its successor", session.UserId);
                await sessions.DeleteAsync(newSessionId);
                var raced = await sessions.GetAsync(incomingSessionId);
                if (raced is { IsRotated: true })
                    return await ForwardOrRevokeAsync(sessions, users, auth, opts, context, logger, raced, prefix);
                return RefreshRefused(AuthStackErrorCodes.SignInRequired);
            }

            AppendRefreshCookie(context, opts, newSessionId, prefix);
            var refreshedAccessToken = auth.IssueAccessToken(user);
            // Prevent caching of tokens by browsers and intermediary proxies
            context.Response.Headers.CacheControl = "no-store";
            if (opts.UseAccessTokenCookie)
            {
                AppendAccessTokenCookie(context, opts, refreshedAccessToken);
                return ContractResults.Ok(new { accessTokenInCookie = true });
            }
            return ContractResults.Ok(new { accessToken = refreshedAccessToken });
        });

        // POST /logout
        group.MapPost("logout", async (
            IAuthStackSessionStore sessions,
            IAuthStackHooks hooks,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            var opts = options.Value;
            var incomingSessionId = context.Request.Cookies[opts.RefreshCookieName];

            var session = incomingSessionId is not null
                ? await sessions.GetAsync(incomingSessionId)
                : null;

            if (session is not null)
            {
                // The cookie can be one a refresh has since replaced: a tab that never received the
                // response, or a refresh and this logout crossing. Ending only that session would
                // leave its successor, and the person signed in after signing out. So every session
                // it led to goes too, down to the live one. It goes before the hook runs, so the
                // time a crossing refresh has to slip in is one store call, not a hook's worth.
                foreach (var sessionId in await SessionAndSuccessorsAsync(sessions, session))
                    await sessions.DeleteAsync(sessionId);

                // OAuth provider refresh-token revocation is not performed here: the session store
                // never held the provider's OAuth refresh token — only an internal session ID.
                // Provider-side revocation would require storing the OAuth token separately (future work).

                try
                {
                    await hooks.OnSignedOutAsync(session.UserId, session.Provider);
                }
                catch (Exception ex)
                {
                    // Hook failures should not prevent local logout — the sessions are already deleted.
                    logger.LogWarning(ex, "OnSignedOutAsync hook threw during logout for user {UserId}", session.UserId);
                }
            }

            DeleteRefreshCookie(context, opts, prefix);
            if (opts.UseAccessTokenCookie)
                DeleteAccessTokenCookie(context, opts);
            return Results.NoContent();
        });

        // Magic-link routes — only registered when the provider is configured (FromAddress set).
        var magicLinkOpts = app.ServiceProvider.GetRequiredService<IOptions<MagicLinkOptions>>();
        if (magicLinkOpts.Value.IsConfigured)
            MagicLinkEndpoints.MapMagicLinkRoutes(group, prefix);

        // Passkey routes — only registered when a relying party is configured.
        var passkeyOpts = app.ServiceProvider.GetRequiredService<IOptions<PasskeyOptions>>();
        if (passkeyOpts.Value.IsConfigured)
            PasskeyEndpoints.MapPasskeyRoutes(group, prefix, app.ServiceProvider);

        // Admin area — only mapped when AddAdmin() was called with AllowAccess configured.
        AdminEndpoints.AddAdminRoutes(group, prefix, app.ServiceProvider);

        // Extension flow endpoints — only registered when Extension flow is enabled
        var flows = app.ServiceProvider.GetRequiredService<IOptions<AuthStackOptions>>().Value.Flows;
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

        // POST /exchange { "state": "<nonce>", "verifier": "<PKCE verifier>" }
        // Always registered: the web flow redeems its nonce here, and an extension redeems its own
        // with the PKCE verifier it started the sign-in with. Both are in the body: a query string
        // is written to the request log of any host that logs requests.
        group.MapPost("exchange", async (
            ExchangeRequest? body,
            IAuthStackStateStore authStates,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            var state = body?.State;
            var verifier = body?.Verifier;
            if (string.IsNullOrEmpty(state))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError, "state is required.");

            // An extension's sign-in is stored under a key derived from its nonce and its challenge
            // (ExtensionExchange). Without the verifier, or with a wrong one, the key doesn't exist:
            // the caller gets what an unknown state gets, and the sign-in stays for the extension.
            var key = string.IsNullOrEmpty(verifier)
                ? state
                : ExtensionExchange.StoreKey(state, ExtensionExchange.ChallengeOf(verifier));
            var authState = await authStates.GetAsync(key);

            // A pending registration is kept under a key derived from the state and the secret in the
            // browser's registration cookie (RegistrationBinding). Another browser has no such cookie,
            // so for it the registration isn't there, and the state it holds is no use.
            var isRegistration = false;
            if (authState is null && string.IsNullOrEmpty(verifier)
                && context.Request.Cookies[options.Value.RegistrationCookieName] is { Length: > 0 } binding)
            {
                key = RegistrationBinding.StoreKey(state, binding);
                authState = await authStates.GetAsync(key);
                isRegistration = authState is not null;
            }
            if (authState is null)
                return StateNotFound();

            // Pending registration — new user has authenticated but not yet confirmed their account.
            // Email+displayName are only returned once (first call) to limit the exposure window;
            // subsequent calls return the status flag only — the client already has the PII.
            if (authState.Email is not null && authState.UserId is null)
            {
                // The callback keeps a pending registration under the derived key only. One found
                // under the bare state didn't come from the callback, so it isn't handed over.
                if (!isRegistration)
                    return StateNotFound();

                // The first answer carries the person's email and name, as the completed sign-in's
                // carries a token: neither belongs in a browser or proxy cache.
                context.Response.Headers.CacheControl = "no-store";
                if (authState.IsEmailRevealed)
                    return ContractResults.Ok(new { status = "registration_required" });
                await authStates.MarkEmailRevealedAsync(key);
                return ContractResults.Ok(new { status = "registration_required", email = authState.Email, name = authState.Name });
            }

            // Not a completed sign-in: a provider redirect still in flight, whose entry holds only
            // the PKCE verifier, or a nonce whose sign-in was refused. Nothing to hand over.
            if (authState.UserId is null || authState.SessionId is null)
                return StateNotFound();

            // Completed. A nonce hands over tokens once, so it is taken before anything is issued, in
            // one atomic step: of two requests that both read it above, only the one that removes
            // it gets the sign-in, and the other is answered as for a nonce already redeemed.
            if (await authStates.ConsumeAsync(key) is not { UserId: { } userId, SessionId: { } sessionId } redeemed)
                return StateNotFound();

            // The sign-in was made some time ago, between the callback and now. The user may have
            // been locked since, or the session ended (a lock does that, as does signing out
            // everywhere), and then it gets no token. The answer is the one for a nonce that is no
            // use: there is nothing here to tell a caller which, and the nonce is spent either way.
            var session = await sessions.GetAsync(sessionId);
            if (session is null)
            {
                logger.LogInformation("[exchange] refused reason=session_gone UserId={UserId}", userId);
                return StateNotFound();
            }

            var admission = await SessionAdmission.CheckAsync(
                session, options.Value, sessions, users, context.RequestServices.GetService<IAuthStackCredentialStore>(), logger, "exchange");
            if (admission.User is not { } user)
                return StateNotFound();

            return SignedIn(context, options.Value, auth, user, sessionId, redeemed.RedirectUrl, prefix);
        });

        // POST /register — confirm opt-in registration after a new user verifies via OAuth
        group.MapPost("register", async (
            RegisterRequest body,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackStateStore authStates,
            IAuthStackHooks hooks,
            IAuthStackStatsStore stats,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (string.IsNullOrWhiteSpace(body.State))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.TokenInvalid, "state is required.");

            if (string.IsNullOrWhiteSpace(body.Name))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError, "name is required.");

            if (body.Name.Trim().Length > AuthStackLimits.NameLength)
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError,
                    $"name must be at most {AuthStackLimits.NameLength} characters.");

            // The state is spent by the one request that takes it, before anything is made: two
            // confirmations of one state, such as a double click, make one sign-in and not two. It
            // stays spent when the sign-in is then refused, as a nonce does at /exchange.
            // Only the browser that signed in names the registration: the key is derived from the
            // state and the secret in its registration cookie (RegistrationBinding). The cookie goes
            // with the state, spent or refused.
            var binding = context.Request.Cookies[options.Value.RegistrationCookieName];
            var authState = string.IsNullOrEmpty(binding)
                ? null
                : await authStates.ConsumeAsync(RegistrationBinding.StoreKey(body.State, binding));
            if (authState is null || authState.Email is null || authState.Provider is null)
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.TokenInvalid,
                    "Registration state not found or expired.");
            DeleteRegistrationCookie(context, options.Value, prefix);

            // The address gained an account since the callback, made elsewhere: sign the person in to it.
            var existing = await users.GetByEmailAsync(authState.Email);
            if (existing is not null)
            {
                if (existing.LockedAt is not null)
                    return ContractResults.Error(
                        StatusCodes.Status403Forbidden, AuthStackErrorCodes.UserLocked, "This account has been locked.");

                existing.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                if (authState.Subject is not null)
                    ProviderIdentityRecorder.Record(existing, authState.Provider!, authState.Subject);
                await users.RecordSignInAsync(existing);

                var existingHookResult = await hooks.OnSignedInAsync(existing, authState.Provider!, isNew: false);
                await SignInStatsRecorder.RecordAsync(stats, existing.UserId, isNew: false, logger);
                var existingSessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(existing.UserId, existingSessionId, authState.Provider, DateTimeOffset.UtcNow.ToString("O"));

                context.Response.Headers.CacheControl = "no-store";
                AppendRefreshCookie(context, options.Value, existingSessionId, prefix);
                var existingAt = auth.IssueAccessToken(existing);
                var existingRedirect = HookRedirect.Of(existingHookResult, options.Value, logger);
                if (options.Value.UseAccessTokenCookie)
                {
                    AppendAccessTokenCookie(context, options.Value, existingAt);
                    return ContractResults.Ok(new { accessTokenInCookie = true, redirectUrl = existingRedirect });
                }
                return ContractResults.Ok(new { accessToken = existingAt, redirectUrl = existingRedirect });
            }

            var newUser = new AuthStackUser
            {
                UserId = Guid.NewGuid().ToString("N"),
                Email = authState.Email,
                Name = body.Name.Trim(),
                CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
                LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
            };

            // The identity proved back at the callback, carried here on the state. Null only for a
            // state written before this field existed, when there is nothing to record.
            if (authState.Subject is not null)
                ProviderIdentityRecorder.Record(newUser, authState.Provider!, authState.Subject);

            try { await users.CreateAsync(newUser); }
            catch (InvalidOperationException)
            {
                return ContractResults.Error(
                    StatusCodes.Status409Conflict, AuthStackErrorCodes.RegistrationConflict,
                    "An account with this email already exists.");
            }

            var newHookResult = await hooks.OnSignedInAsync(newUser, authState.Provider!, isNew: true);
            await SignInStatsRecorder.RecordAsync(stats, newUser.UserId, isNew: true, logger);
            var newSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(newUser.UserId, newSessionId, authState.Provider, DateTimeOffset.UtcNow.ToString("O"));

            context.Response.Headers.CacheControl = "no-store";
            AppendRefreshCookie(context, options.Value, newSessionId, prefix);
            var newAt = auth.IssueAccessToken(newUser);
            var newRedirect = HookRedirect.Of(newHookResult, options.Value, logger);
            if (options.Value.UseAccessTokenCookie)
            {
                AppendAccessTokenCookie(context, options.Value, newAt);
                return ContractResults.Ok(new { accessTokenInCookie = true, redirectUrl = newRedirect });
            }
            return ContractResults.Ok(new { accessToken = newAt, redirectUrl = newRedirect });
        });

        return app;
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

    /// <summary>The answer to a sign-in that is complete, for /exchange and /magic-link/verify alike: the
    /// refresh cookie is set, and the access token goes in the body, or in its cookie when
    /// <see cref="AuthStackOptions.UseAccessTokenCookie"/> is set.</summary>
    internal static IResult SignedIn(
        HttpContext context, AuthStackOptions options, IAuthService auth, AuthStackUser user,
        string sessionId, string? redirectUrl, string prefix)
    {
        var accessToken = auth.IssueAccessToken(user);

        // Prevent caching of tokens by browsers and intermediary proxies
        context.Response.Headers.CacheControl = "no-store";

        AppendRefreshCookie(context, options, sessionId, prefix);
        if (options.UseAccessTokenCookie)
        {
            AppendAccessTokenCookie(context, options, accessToken);
            return ContractResults.Ok(new { status = "ok", accessTokenInCookie = true, redirectUrl });
        }
        return ContractResults.Ok(new { status = "ok", accessToken, redirectUrl });
    }

    /// <summary>The answer to an /exchange that has nothing to hand over: the state is unknown,
    /// expired, not a completed sign-in, or an extension's without its verifier. One answer for all,
    /// so a caller learns nothing about which.</summary>
    private static IResult StateNotFound() =>
        ContractResults.Error(
            StatusCodes.Status404NotFound, AuthStackErrorCodes.TokenInvalid, "State token not found or expired.");

    /// <summary>The answer to a /refresh with no session to refresh, so the person signs in again.
    /// The code says why: <c>sign_in_required</c> for no session or an expired one,
    /// <c>session_revoked</c> for one that was ended, <c>user_locked</c> for a locked account.</summary>
    private static IResult RefreshRefused(string code) =>
        ContractResults.Error(StatusCodes.Status401Unauthorized, code, code switch
        {
            AuthStackErrorCodes.SessionRevoked => "The session was ended. Sign in again.",
            AuthStackErrorCodes.UserLocked => "This account has been locked.",
            _ => "There is no session. Sign in again.",
        });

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

    private const int MaxRotationHops = 5;

    /// <summary>Handles a /refresh request that landed on an already-rotated session: forwards it to the
    /// live session at the end of the rotation chain when every hop is within its grace window, or treats
    /// the replay as theft (RFC 6819 §5.2.2.3) — cascade-revoking the user's sessions — otherwise.</summary>
    private static async Task<IResult> ForwardOrRevokeAsync(
        IAuthStackSessionStore sessions,
        IAuthStackUserStore users,
        IAuthService auth,
        AuthStackOptions opts,
        HttpContext context,
        ILogger logger,
        AuthStackSession tombstone,
        string prefix)
    {
        var successor = await FollowRotationChainAsync(sessions, tombstone, opts);
        if (successor is null)
        {
            logger.LogWarning("[refresh] 401 reason=session_rotated_replayed UserId={UserId} — cascade-revoking all sessions", tombstone.UserId);
            await sessions.DeleteAllForUserAsync(tombstone.UserId);
            DeleteRefreshCookie(context, opts, prefix);
            return RefreshRefused(AuthStackErrorCodes.SessionRevoked);
        }

        // The session it leads to is given a token only if it may have one, as at a plain refresh: a
        // user locked in the meantime, or a passkey removed, is refused here too.
        var admission = await SessionAdmission.CheckAsync(
            successor, opts, sessions, users, context.RequestServices.GetService<IAuthStackCredentialStore>(), logger, "refresh");
        if (admission.User is not { } user)
        {
            DeleteRefreshCookie(context, opts, prefix);
            return RefreshRefused(admission.RefusalCode!);
        }

        AppendRefreshCookie(context, opts, successor.SessionId, prefix);
        var accessToken = auth.IssueAccessToken(user);
        // Prevent caching of tokens by browsers and intermediary proxies
        context.Response.Headers.CacheControl = "no-store";
        if (opts.UseAccessTokenCookie)
        {
            AppendAccessTokenCookie(context, opts, accessToken);
            return ContractResults.Ok(new { accessTokenInCookie = true });
        }
        return ContractResults.Ok(new { accessToken });
    }

    /// <summary>The session in a cookie and every session that replaced it, down to the live one: the
    /// ones a sign-out has to end. Unlike <see cref="FollowRotationChainAsync"/> it ignores the grace
    /// window, since signing out ends the session however long ago it rotated; it stops at the hop cap,
    /// or at a successor that is already gone.</summary>
    private static async Task<List<string>> SessionAndSuccessorsAsync(
        IAuthStackSessionStore sessions, AuthStackSession first)
    {
        var ids = new List<string> { first.SessionId };
        var current = first;
        for (var hop = 0; hop < MaxRotationHops && current.IsRotated && !string.IsNullOrEmpty(current.SuccessorSessionId); hop++)
        {
            var successor = await sessions.GetAsync(current.SuccessorSessionId);
            if (successor is null)
                break;

            ids.Add(successor.SessionId);
            current = successor;
        }
        return ids;
    }

    /// <summary>Follows a rotation tombstone's SuccessorSessionId chain to the live session it leads to.
    /// Each hop must be within AuthStackOptions.RotationGraceSeconds of its own RotatedAt, so a chain of
    /// crossed requests converges on one live session while a genuinely stale replay does not. Returns
    /// null — treated as theft by the caller — when a tombstone has no recorded successor (written before
    /// this field existed), a hop is outside its window, the chain exceeds the hop cap, or a successor
    /// cannot be found.</summary>
    private static async Task<AuthStackSession?> FollowRotationChainAsync(
        IAuthStackSessionStore sessions, AuthStackSession tombstone, AuthStackOptions opts)
    {
        var current = tombstone;
        for (var hop = 0; hop < MaxRotationHops; hop++)
        {
            if (string.IsNullOrEmpty(current.SuccessorSessionId) || string.IsNullOrEmpty(current.RotatedAt))
                return null;

            if (!DateTimeOffset.TryParse(current.RotatedAt, out var rotatedAt)
                || rotatedAt.AddSeconds(opts.RotationGraceSeconds) < DateTimeOffset.UtcNow)
                return null;

            var successor = await sessions.GetAsync(current.SuccessorSessionId);
            if (successor is null)
                return null;

            if (!successor.IsRotated)
                return successor;

            current = successor;
        }
        return null;
    }

    internal static void AppendRefreshCookie(HttpContext ctx, AuthStackOptions opts, string token, string prefix) =>
        ctx.Response.Cookies.Append(opts.RefreshCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
            MaxAge = TimeSpan.FromMinutes(opts.SessionIdleMinutes),
        });

    private static void DeleteRefreshCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
        ctx.Response.Cookies.Delete(opts.RefreshCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
        });

    internal static void AppendAccessTokenCookie(HttpContext ctx, AuthStackOptions opts, string token) =>
        ctx.Response.Cookies.Append(opts.AccessTokenCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = TimeSpan.FromMinutes(opts.AccessTokenMinutes),
        });

    private static void DeleteAccessTokenCookie(HttpContext ctx, AuthStackOptions opts) =>
        ctx.Response.Cookies.Delete(opts.AccessTokenCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
        });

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

    /// <summary>How many hex characters of a hash of a state's id name its CSRF cookie. 16 are 64 bits,
    /// more than enough to keep one browser's concurrent sign-ins apart, and keep the name short.</summary>
    private const int CsrfCookieSuffixLength = 16;

    /// <summary>The name of the cookie that binds one sign-in's callback to the browser that began it:
    /// <see cref="AuthStackOptions.StateCsrfCookieName"/>, then an underscore and a hash of the id of
    /// the sign-in's state token. One cookie for every sign-in meant a second tab overwrote the first's,
    /// and the first's callback then failed <c>csrf_invalid</c>. The id is base64 with <c>/</c> and
    /// <c>=</c> in it, which a cookie name cannot hold, so its hash is used.</summary>
    internal static string CsrfCookieName(AuthStackOptions opts, string stateNonce) =>
        $"{opts.StateCsrfCookieName}_" +
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(stateNonce)))[..CsrfCookieSuffixLength].ToLowerInvariant();

    private static void AppendCsrfCookie(
        HttpContext ctx, AuthStackOptions opts, string csrfToken, string stateNonce, string prefix) =>
        ctx.Response.Cookies.Append(CsrfCookieName(opts, stateNonce), csrfToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            // Lax (not Strict): the OAuth provider redirect is a cross-site top-level navigation;
            // Strict would block this cookie from being sent at /callback.
            SameSite = SameSiteMode.Lax,
            // Must match the actual callback route (/{prefix}/oauth/callback), not /{prefix}/callback —
            // cookie path matching requires the request path to start with Path, so the oauth/ segment is required.
            Path = RoutePath.Of(prefix, "oauth/callback"),
            MaxAge = TimeSpan.FromMinutes(10),
        });

    private static void DeleteCsrfCookie(HttpContext ctx, AuthStackOptions opts, string stateNonce, string prefix) =>
        ctx.Response.Cookies.Delete(CsrfCookieName(opts, stateNonce), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix, "oauth/callback"),
        });

    /// <summary>Hands the browser the secret that binds its pending registration to it (RegistrationBinding).
    /// Lax, like the other cookies: the callback is a cross-site top-level navigation, and the cookie is
    /// sent back to /exchange and /register.</summary>
    private static void AppendRegistrationCookie(HttpContext ctx, AuthStackOptions opts, string binding, string prefix) =>
        ctx.Response.Cookies.Append(opts.RegistrationCookieName, binding, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
            MaxAge = RegistrationBinding.Lifetime,
        });

    private static void DeleteRegistrationCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
        ctx.Response.Cookies.Delete(opts.RegistrationCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
        });
}
