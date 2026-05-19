using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Providers.Oidc;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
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
            IOptions<AuthStackOptions> options,
            IOptions<MagicLinkOptions> magicLink) =>
        {
            var configured = options.Value.Providers
                .Where(kvp => !kvp.Key.Equals("magic-link", StringComparison.OrdinalIgnoreCase)
                           && kvp.Value.IsConfigured)
                .Select(kvp => new { id = kvp.Key, type = kvp.Value.Type });

            if (!magicLink.Value.IsConfigured)
                return Results.Ok(configured);

            return Results.Ok(configured.Append(new { id = "magic-link", type = "magic-link" }));
        });

        // GET /oauth/login?provider=google|microsoft|github
        oauth.MapGet("login", async (
            string provider,
            IEnumerable<IAuthStackOAuthProvider> providers,
            IAuthService auth,
            IAuthStackStateStore authStates,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            HttpRequest request) =>
        {
            if (string.IsNullOrWhiteSpace(provider))
                return Results.BadRequest(new { message = "provider is required." });

            var oauthProvider = GetProvider(providers, provider);
            if (oauthProvider is null)
                return Results.BadRequest(new { message = $"Unknown provider '{provider}'." });

            // Bind state JWT to a per-login CSRF token: raw token in HttpOnly cookie, its SHA-256
            // hash in the signed JWT. /callback verifies they match, preventing login-CSRF where an
            // attacker injects their own state into the victim's browser.
            var csrfToken = GenerateCsrfToken();
            AppendCsrfCookie(context, options.Value, csrfToken, prefix);

            // Generate a per-login OIDC nonce and carry it in the signed state JWT so /callback
            // can verify the id_token nonce claim. Non-OIDC providers (GitHub) ignore it.
            var oidcNonce = GenerateOidcNonce();
            var (state, stateNonce) = auth.CreateStateToken(provider, csrfHash: HashCsrfToken(csrfToken), oidcNonce: oidcNonce);

            // Generate PKCE and persist the verifier keyed by the state JWT nonce so /callback
            // can retrieve it. The challenge is sent to the provider; the verifier stays server-side.
            var (codeVerifier, codeChallenge) = PkceHelper.Generate();
            await authStates.CreateAsync(stateNonce, codeVerifier);

            var callbackUri = BuildCallbackUri(options.Value, request, prefix);
            return Results.Redirect(oauthProvider.BuildAuthorizationUrl(callbackUri, state, oidcNonce, codeChallenge));
        });

        // GET /oauth/callback?code=...&state=...
        oauth.MapGet("callback", async (
            string code,
            string state,
            IEnumerable<IAuthStackOAuthProvider> providers,
            IAuthService auth,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackStateStore authStates,
            IAuthStackHooks hooks,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            HttpRequest request,
            ILogger<AuthService> logger) =>
        {
            StateTokenPayload payload;
            try { payload = auth.ValidateStateToken(state); }
            catch (InvalidOperationException ex)
            {
                return Results.BadRequest(new { message = ex.Message });
            }

            // Enforce single-use before any external calls: a valid JWT signature is not enough —
            // the same signed token could be replayed within its 5-min window if not consumed here.
            if (!await authStates.TryMarkStateJtiConsumedAsync(payload.Nonce))
                return Results.BadRequest(new { error = "state_replayed", message = "State token has already been used." });

            // Verify the CSRF binding: the raw cookie value must hash to the value embedded in the JWT.
            // This prevents login-CSRF — an attacker who injects their own state into the victim's
            // browser cannot produce a cookie that matches the hash in the signed JWT.
            var csrfCookieValue = context.Request.Cookies[options.Value.StateCsrfCookieName];
            if (string.IsNullOrEmpty(csrfCookieValue) || string.IsNullOrEmpty(payload.CsrfHash))
                return Results.BadRequest(new { error = "csrf_missing", message = "CSRF binding cookie is missing." });
            if (!string.Equals(HashCsrfToken(csrfCookieValue), payload.CsrfHash, StringComparison.Ordinal))
                return Results.BadRequest(new { error = "csrf_invalid", message = "CSRF binding token does not match." });
            // Delete the CSRF cookie — it's single-use and bound to this state JWT only.
            DeleteCsrfCookie(context, options.Value, prefix);

            var oauthProvider = GetProvider(providers, payload.Provider);
            if (oauthProvider is null)
                return Results.BadRequest(new { message = $"Unknown provider '{payload.Provider}' in state token." });

            // Retrieve PKCE verifier from the pre-login state entry (web flow, keyed by the state
            // JWT nonce) or the ext-connect state entry (ext flow, keyed by the ext state token).
            // The ext entry is kept alive through CompleteAsync; the web login entry is deleted here.
            string? codeVerifier;
            if (payload.ExtState is not null)
            {
                var extEntry = await authStates.GetAsync(payload.ExtState);
                codeVerifier = extEntry?.CodeVerifier;
            }
            else
            {
                var loginEntry = await authStates.GetAsync(payload.Nonce);
                codeVerifier = loginEntry?.CodeVerifier;
                await authStates.DeleteAsync(payload.Nonce);
            }

            AuthStackUserInfo userInfo;
            try { userInfo = await oauthProvider.ExchangeCodeAsync(code, BuildCallbackUri(options.Value, request, prefix), payload.OidcNonce, codeVerifier); }
            catch (InvalidOperationException ex)
            {
                return Results.BadRequest(new { message = ex.Message });
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "OAuth provider error during code exchange for provider {Provider}", payload.Provider);
                return Results.Problem(detail: "An upstream error occurred.", statusCode: 502, title: "OAuth exchange failed.");
            }

            var existingUser = await users.GetByEmailAsync(userInfo.Email);

            var frontendBase = BuildFrontendBase(options.Value, request);
            var useHash = options.Value.UseHashCallback;

            // Extension flow: auto-create new users (extensions need tokens immediately)
            if (payload.ExtState is not null)
            {
                AuthStackUser extUser;
                bool extIsNew;
                if (existingUser is not null)
                {
                    extUser = existingUser;
                    extIsNew = false;
                    extUser.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                    await users.SaveAsync(extUser);
                }
                else
                {
                    extUser = NewUser(userInfo);
                    try { await users.CreateAsync(extUser); extIsNew = true; }
                    catch (InvalidOperationException)
                    {
                        extUser = (await users.GetByEmailAsync(userInfo.Email))!;
                        extIsNew = false;
                    }
                }

                var extResult = await hooks.OnSignedInAsync(extUser, payload.Provider, extIsNew);
                var extSessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(extUser.UserId, extSessionId, payload.Provider, DateTimeOffset.UtcNow.ToString("O"));
                await authStates.CompleteAsync(payload.ExtState, extUser.UserId, extSessionId, extResult.RedirectUrl);
                var extPath = useHash ? "/#/ext-connected?state=" : "/ext-connected?state=";
                return Results.Redirect($"{frontendBase}{extPath}{Uri.EscapeDataString(payload.ExtState)}");
            }

            // Web flow: one-time nonce exchange — tokens are never placed in the browser URL.
            var nonce = auth.CreateRefreshToken();
            await authStates.CreateAsync(nonce); // no codeVerifier — PKCE was already used above

            if (existingUser is not null)
            {
                // Returning user — sign in directly
                existingUser.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                await users.SaveAsync(existingUser);

                var hookResult = await hooks.OnSignedInAsync(existingUser, payload.Provider, isNew: false);
                var sessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(existingUser.UserId, sessionId, payload.Provider, DateTimeOffset.UtcNow.ToString("O"));
                await authStates.CompleteAsync(nonce, existingUser.UserId, sessionId, hookResult.RedirectUrl);
            }
            else
            {
                // New user — store verified OAuth info and wait for registration confirmation
                await authStates.PendAsync(nonce, userInfo.Email, userInfo.Name, payload.Provider);
            }

            var callbackPath = useHash ? "/#/auth/callback?nonce=" : "/auth/callback?nonce=";
            return Results.Redirect($"{frontendBase}{callbackPath}{Uri.EscapeDataString(nonce)}");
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

            // Debug: inspect cookie config and whether the browser sent the refresh cookie.
            logger.LogInformation(
                "[refresh] RefreshCookieName={CookieName} IncomingSessionId={SessionId} SessionIdleMinutes={IdleMinutes} AbsoluteMinutes={AbsoluteMinutes}",
                opts.RefreshCookieName,
                incomingSessionId ?? "<null>",
                (object)opts.SessionIdleMinutes,
                (object?)opts.SessionAbsoluteMinutes);

            if (string.IsNullOrEmpty(incomingSessionId))
                return Results.Unauthorized();

            var AuthStackSession = await sessions.GetAsync(incomingSessionId);
            logger.LogInformation(
                "[refresh] Session lookup: Found={Found} UserId={UserId} Provider={Provider} IsRotated={IsRotated} ExpiresAt={ExpiresAt} LoginAt={LoginAt}",
                AuthStackSession is not null,
                AuthStackSession?.UserId ?? "<null>",
                AuthStackSession?.Provider ?? "<null>",
                AuthStackSession?.IsRotated,
                AuthStackSession?.ExpiresAt ?? "<null>",
                AuthStackSession?.LoginAt ?? "<null>");
            if (AuthStackSession is null)
                return Results.Unauthorized();

            // RFC 6819 §5.2.2.3: a rotated-tombstone appearing here means the old cookie was
            // replayed after rotation — which implies theft. Cascade-revoke all user sessions so
            // neither the attacker nor the real user retains a valid session; both must re-authenticate.
            if (AuthStackSession.IsRotated)
            {
                logger.LogWarning("[refresh] 401 reason=session_rotated_replayed UserId={UserId} — cascade-revoking all sessions", AuthStackSession.UserId);
                await sessions.DeleteAllForUserAsync(AuthStackSession.UserId);
                DeleteRefreshCookie(context, opts, prefix);
                return Results.Unauthorized();
            }

            // Note: DynamoDB TTL eviction may have up to ~48h lag; we enforce expiry at the application level
            // to ensure immediate revocation. InMemory store is redundant but harmless.
            if (!DateTimeOffset.TryParse(AuthStackSession.ExpiresAt, out var expiresAt) || expiresAt < DateTimeOffset.UtcNow)
            {
                logger.LogInformation("[refresh] 401 reason=session_idle_expired UserId={UserId} ExpiresAt={ExpiresAt} Now={Now}", AuthStackSession.UserId, AuthStackSession.ExpiresAt, DateTimeOffset.UtcNow);
                await sessions.DeleteAsync(incomingSessionId);
                return Results.Unauthorized();
            }

            var user = await users.GetAsync(AuthStackSession.UserId);
            if (user is null)
            {
                logger.LogWarning("[refresh] 401 reason=user_not_found UserId={UserId}", AuthStackSession.UserId);
                return Results.Unauthorized();
            }

            // Enforce absolute session cap: if the original sign-in time plus the absolute limit has
            // passed, the session is expired regardless of recent activity. Delete and sign the user out.
            if (opts.SessionAbsoluteMinutes.HasValue
                && DateTimeOffset.TryParse(AuthStackSession.LoginAt, out var loginAt)
                && loginAt.AddMinutes(opts.SessionAbsoluteMinutes.Value) < DateTimeOffset.UtcNow)
            {
                logger.LogInformation("[refresh] 401 reason=absolute_cap_exceeded UserId={UserId} LoginAt={LoginAt} CapMinutes={Cap}", AuthStackSession.UserId, AuthStackSession.LoginAt, opts.SessionAbsoluteMinutes);
                await sessions.DeleteAsync(incomingSessionId);
                DeleteRefreshCookie(context, opts, prefix);
                return Results.Unauthorized();
            }

            // Rotate: atomically claim the session via CAS. A false return means a concurrent /refresh
            // request already rotated this session — the winning request already set the new cookie,
            // so the client will retry with it. Return 401 without creating a second new session.
            if (!await sessions.MarkRotatedAsync(incomingSessionId))
            {
                logger.LogInformation("[refresh] 401 reason=concurrent_rotation_lost UserId={UserId} — another request won the CAS", AuthStackSession.UserId);
                return Results.Unauthorized();
            }

            var newSessionId = auth.CreateRefreshToken();
            // Carry LoginAt forward so the absolute cap anchors to the original sign-in, not the rotation.
            await sessions.CreateAsync(user.UserId, newSessionId, AuthStackSession.Provider, AuthStackSession.LoginAt);

            AppendRefreshCookie(context, opts, newSessionId, prefix);
            var refreshedAccessToken = auth.IssueAccessToken(user);
            // Prevent caching of tokens by browsers and intermediary proxies
            context.Response.Headers.CacheControl = "no-store";
            if (opts.UseAccessTokenCookie)
            {
                AppendAccessTokenCookie(context, opts, refreshedAccessToken);
                return Results.Ok(new { accessTokenInCookie = true });
            }
            return Results.Ok(new { accessToken = refreshedAccessToken });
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

            var AuthStackSession = incomingSessionId is not null
                ? await sessions.GetAsync(incomingSessionId)
                : null;

            if (AuthStackSession is not null)
            {
                // OAuth provider refresh-token revocation is not performed here: the session store
                // never held the provider's OAuth refresh token — only an internal session ID.
                // Provider-side revocation would require storing the OAuth token separately (future work).

                try
                {
                    await hooks.OnSignedOutAsync(AuthStackSession.UserId, AuthStackSession.Provider);
                }
                catch (Exception ex)
                {
                    // Hook failures should not prevent local logout — the session is still deleted.
                    logger.LogWarning(ex, "OnSignedOutAsync hook threw during logout for user {UserId}", AuthStackSession.UserId);
                }
                await sessions.DeleteAsync(incomingSessionId!);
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

        // Extension flow endpoints — only registered when Extension flow is enabled
        var flows = app.ServiceProvider.GetRequiredService<IOptions<AuthStackOptions>>().Value.Flows;
        if (flows.HasFlag(AuthFlows.Extension))
        {
            oauth.MapGet("ext-connect", async (
                string provider,
                string state,
                IEnumerable<IAuthStackOAuthProvider> providers,
                IAuthService auth,
                IAuthStackStateStore authStates,
                IOptions<AuthStackOptions> options,
                HttpContext context,
                HttpRequest request) =>
            {
                if (string.IsNullOrWhiteSpace(state))
                    return Results.BadRequest(new { message = "state is required." });

                if (state.Length > 512)
                    return Results.BadRequest(new { message = "state parameter exceeds maximum allowed length." });

                var oauthProvider = GetProvider(providers, provider);
                if (oauthProvider is null)
                    return Results.BadRequest(new { message = $"Unknown provider '{provider}'." });

                // Same CSRF binding as /login — the extension flow also lands at /callback.
                var csrfToken = GenerateCsrfToken();
                AppendCsrfCookie(context, options.Value, csrfToken, prefix);

                var extOidcNonce = GenerateOidcNonce();
                var (extCodeVerifier, extCodeChallenge) = PkceHelper.Generate();
                // Store verifier in the ext state entry so /callback can retrieve it by ext state token.
                await authStates.CreateAsync(state, extCodeVerifier);
                var (internalState, _) = auth.CreateStateToken(provider, extState: state, csrfHash: HashCsrfToken(csrfToken), oidcNonce: extOidcNonce);
                var callbackUri = BuildCallbackUri(options.Value, request, prefix);
                return Results.Redirect(oauthProvider.BuildAuthorizationUrl(callbackUri, internalState, extOidcNonce, extCodeChallenge));
        // Note: /exchange is always registered (not flow-conditional) because it's used by both flows:
        // - Web flow: one-time nonce exchange for tokens at callback
        // - Extension flow: extension polls for pending auth state
            });
        }

        group.MapGet("exchange", async (
            string state,
            IAuthStackStateStore authStates,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            // Used by both flows:
            // - Web flow: client exchanges the nonce for tokens (one-time)
            // - Extension flow: extension polls continuously until OAuth completes
            var authState = await authStates.GetAsync(state);
            if (authState is null)
                return Results.NotFound(new { error = "token_invalid", message = "State token not found or expired." });

            // Pending registration — new user has authenticated but not yet confirmed their account.
            // Email+displayName are only returned once (first call) to limit the exposure window;
            // subsequent calls return the status flag only — the client already has the PII.
            if (authState.Email is not null && authState.UserId is null)
            {
                if (authState.IsEmailRevealed)
                    return Results.Ok(new { status = "registration_required" });
                await authStates.MarkEmailRevealedAsync(state);
                return Results.Ok(new { status = "registration_required", email = authState.Email, name = authState.Name });
            }

            // Extension flow polling — OAuth not yet complete
            if (authState.UserId is null || authState.SessionId is null)
                return Results.Ok(new { status = "pending" });

            // Completed — issue tokens
            var user = await users.GetAsync(authState.UserId);
            if (user is null)
                return Results.Problem(statusCode: 500, title: "User not found after OAuth.");

            var accessToken = auth.IssueAccessToken(user);
            var sessionId = authState.SessionId;
            await authStates.DeleteAsync(state);

            // Prevent caching of tokens by browsers and intermediary proxies
            context.Response.Headers.CacheControl = "no-store";

            AppendRefreshCookie(context, options.Value, sessionId!, prefix);
            if (options.Value.UseAccessTokenCookie)
            {
                AppendAccessTokenCookie(context, options.Value, accessToken);
                return Results.Ok(new { status = "ok", accessTokenInCookie = true, redirectUrl = authState.RedirectUrl });
            }
            return Results.Ok(new { status = "ok", accessToken, redirectUrl = authState.RedirectUrl });
        });

        // POST /register — confirm opt-in registration after a new user verifies via OAuth
        group.MapPost("register", async (
            RegisterRequest body,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackStateStore authStates,
            IAuthStackHooks hooks,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            if (string.IsNullOrWhiteSpace(body.State))
                return Results.BadRequest(new { error = "token_invalid", message = "state is required." });

            if (string.IsNullOrWhiteSpace(body.Name))
                return Results.BadRequest(new { error = "validation_error", message = "name is required." });

            var authState = await authStates.GetAsync(body.State);
            if (authState is null || authState.Email is null || authState.Provider is null)
                return Results.BadRequest(new { error = "token_invalid", message = "Registration state not found or expired." });

            // Race condition: concurrent submission — treat as sign-in if already registered
            var existing = await users.GetByEmailAsync(authState.Email);
            if (existing is not null)
            {
                existing.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                await users.SaveAsync(existing);

                var existingHookResult = await hooks.OnSignedInAsync(existing, authState.Provider!, isNew: false);
                var existingSessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(existing.UserId, existingSessionId, authState.Provider, DateTimeOffset.UtcNow.ToString("O"));
                await authStates.DeleteAsync(body.State);

                context.Response.Headers.CacheControl = "no-store";
                AppendRefreshCookie(context, options.Value, existingSessionId, prefix);
                var existingAt = auth.IssueAccessToken(existing);
                if (options.Value.UseAccessTokenCookie)
                {
                    AppendAccessTokenCookie(context, options.Value, existingAt);
                    return Results.Ok(new { accessTokenInCookie = true, redirectUrl = existingHookResult.RedirectUrl });
                }
                return Results.Ok(new { accessToken = existingAt, redirectUrl = existingHookResult.RedirectUrl });
            }

            var newUser = new AuthStackUser
            {
                UserId = Guid.NewGuid().ToString("N"),
                Email = authState.Email,
                Name = body.Name.Trim(),
                CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
                LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
            };

            try { await users.CreateAsync(newUser); }
            catch (InvalidOperationException)
            {
                return Results.Conflict(new { error = "registration_conflict", message = "An account with this email already exists." });
            }

            var newHookResult = await hooks.OnSignedInAsync(newUser, authState.Provider!, isNew: true);
            var newSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(newUser.UserId, newSessionId, authState.Provider, DateTimeOffset.UtcNow.ToString("O"));
            await authStates.DeleteAsync(body.State);

            context.Response.Headers.CacheControl = "no-store";
            AppendRefreshCookie(context, options.Value, newSessionId, prefix);
            var newAt = auth.IssueAccessToken(newUser);
            if (options.Value.UseAccessTokenCookie)
            {
                AppendAccessTokenCookie(context, options.Value, newAt);
                return Results.Ok(new { accessTokenInCookie = true, redirectUrl = newHookResult.RedirectUrl });
            }
            return Results.Ok(new { accessToken = newAt, redirectUrl = newHookResult.RedirectUrl });
        });

        return app;
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static IAuthStackOAuthProvider? GetProvider(IEnumerable<IAuthStackOAuthProvider> providers, string name) =>
        providers.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    private static string BuildCallbackUri(AuthStackOptions options, HttpRequest request, string prefix)
    {
        var baseUrl = string.IsNullOrEmpty(options.BackendUrl)
            ? $"{request.Scheme}://{request.Host}"
            : options.BackendUrl;
        // Must match the actual route: /{prefix}/oauth/callback (the oauth sub-group sits between prefix and callback)
        return $"{baseUrl}/{prefix.Trim('/')}/oauth/callback";
    }

    private static string BuildFrontendBase(AuthStackOptions options, HttpRequest request)
    {
        if (!string.IsNullOrEmpty(options.FrontendUrl)) return options.FrontendUrl;
        if (!string.IsNullOrEmpty(options.BackendUrl)) return options.BackendUrl;
        return $"{request.Scheme}://{request.Host}";
    }

    private static void AppendRefreshCookie(HttpContext ctx, AuthStackOptions opts, string token, string prefix) =>
        ctx.Response.Cookies.Append(opts.RefreshCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = $"/{prefix.Trim('/')}/",
            MaxAge = TimeSpan.FromMinutes(opts.SessionIdleMinutes),
        });

    private static void DeleteRefreshCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
        ctx.Response.Cookies.Delete(opts.RefreshCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = $"/{prefix.Trim('/')}/",
        });

    private static void AppendAccessTokenCookie(HttpContext ctx, AuthStackOptions opts, string token) =>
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

    private static AuthStackUser NewUser(AuthStackUserInfo info) => new()
    {
        UserId = Guid.NewGuid().ToString("N"),
        Email = info.Email,
        Name = info.Name,
        CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
        LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
    };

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

    private static void AppendCsrfCookie(HttpContext ctx, AuthStackOptions opts, string csrfToken, string prefix) =>
        ctx.Response.Cookies.Append(opts.StateCsrfCookieName, csrfToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            // Lax (not Strict): the OAuth provider redirect is a cross-site top-level navigation;
            // Strict would block this cookie from being sent at /callback.
            SameSite = SameSiteMode.Lax,
            // Must match the actual callback route (/{prefix}/oauth/callback), not /{prefix}/callback —
            // cookie path matching requires the request path to start with Path, so the oauth/ segment is required.
            Path = $"/{prefix.Trim('/')}/oauth/callback",
            MaxAge = TimeSpan.FromMinutes(10),
        });

    private static void DeleteCsrfCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
        ctx.Response.Cookies.Delete(opts.StateCsrfCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = $"/{prefix.Trim('/')}/oauth/callback",
        });
}
