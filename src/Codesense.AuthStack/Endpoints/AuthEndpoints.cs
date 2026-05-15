using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Hooks;
using Codesense.AuthStack.Models;
using Codesense.AuthStack.Providers;
using Codesense.AuthStack.Services;
using Codesense.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RegisterRequest = Codesense.AuthStack.Models.RegisterRequest;

namespace Codesense.AuthStack.Endpoints;

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapOAuthRoutes(
        this IEndpointRouteBuilder app,
        string prefix = "api/v1/auth")
    {
        var group = app.MapGroup(prefix);

        // GET /login?provider=google|microsoft|github
        group.MapGet("login", (
            string provider,
            IEnumerable<IAuthStackOAuthProvider> providers,
            IAuthService auth,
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
            // can verify the id_token nonce claim. Non-OIDC providers (GitHub, Google) ignore it.
            var oidcNonce = GenerateOidcNonce();
            var state = auth.CreateStateToken(provider, csrfHash: HashCsrfToken(csrfToken), oidcNonce: oidcNonce);
            var callbackUri = BuildCallbackUri(options.Value, request, prefix);
            return Results.Redirect(oauthProvider.BuildAuthorizationUrl(callbackUri, state, oidcNonce));
        });

        // GET /callback?code=...&state=...
        group.MapGet("callback", async (
            string code,
            string state,
            IEnumerable<IAuthStackOAuthProvider> providers,
            IAuthService auth,
            IAuthStackIdentityStore users,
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

            AuthStackUserInfo userInfo;
            try { userInfo = await oauthProvider.ExchangeCodeAsync(code, BuildCallbackUri(options.Value, request, prefix), payload.OidcNonce); }
            catch (InvalidOperationException ex)
            {
                return Results.BadRequest(new { message = ex.Message });
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "OAuth provider error during code exchange for provider {Provider}", payload.Provider);
                return Results.Problem(detail: "An upstream error occurred.", statusCode: 502, title: "OAuth exchange failed.");
            }

            var existingIdentity = await users.GetByEmailAsync(userInfo.Email);

            var frontendBase = BuildFrontendBase(options.Value, request);
            var useHash = options.Value.UseHashCallback;

            // Extension flow: auto-create new users (extensions need tokens immediately)
            if (payload.ExtState is not null)
            {
                AuthStackIdentity extIdentity;
                bool extIsNew;
                if (existingIdentity is not null)
                {
                    extIdentity = existingIdentity;
                    extIsNew = false;
                    if (!extIdentity.Providers.Contains(payload.Provider, StringComparer.OrdinalIgnoreCase))
                        extIdentity.Providers.Add(payload.Provider);
                    extIdentity.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                    await users.SaveAsync(extIdentity);
                }
                else
                {
                    extIdentity = NewIdentity(userInfo, payload.Provider);
                    try { await users.CreateAsync(extIdentity); extIsNew = true; }
                    catch (InvalidOperationException)
                    {
                        extIdentity = (await users.GetByEmailAsync(userInfo.Email))!;
                        extIsNew = false;
                    }
                }

                var extResult = await hooks.OnSignedInAsync(extIdentity, payload.Provider, extIsNew);
                var extSessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(extIdentity.UserId, extSessionId, payload.Provider);
                await authStates.CompleteAsync(payload.ExtState, extIdentity.UserId, extSessionId, extResult.RedirectUrl);
                var extPath = useHash ? "/#/ext-connected?state=" : "/ext-connected?state=";
                return Results.Redirect($"{frontendBase}{extPath}{Uri.EscapeDataString(payload.ExtState)}");
            }

            // Web flow: one-time nonce exchange — tokens are never placed in the browser URL.
            var nonce = auth.CreateRefreshToken();
            await authStates.CreateAsync(nonce);

            if (existingIdentity is not null)
            {
                // Returning user — sign in directly
                if (!existingIdentity.Providers.Contains(payload.Provider, StringComparer.OrdinalIgnoreCase))
                    existingIdentity.Providers.Add(payload.Provider);
                existingIdentity.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                await users.SaveAsync(existingIdentity);

                var hookResult = await hooks.OnSignedInAsync(existingIdentity, payload.Provider, isNew: false);
                var sessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(existingIdentity.UserId, sessionId, payload.Provider);
                await authStates.CompleteAsync(nonce, existingIdentity.UserId, sessionId, hookResult.RedirectUrl);
            }
            else
            {
                // New user — store verified OAuth info and wait for registration confirmation
                await authStates.PendAsync(nonce, userInfo.Email, userInfo.DisplayName, payload.Provider);
            }

            var callbackPath = useHash ? "/#/auth/callback?nonce=" : "/auth/callback?nonce=";
            return Results.Redirect($"{frontendBase}{callbackPath}{Uri.EscapeDataString(nonce)}");
        });

        // POST /refresh
        group.MapPost("refresh", async (
            IAuthStackSessionStore sessions,
            IAuthStackIdentityStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            var opts = options.Value;
            var incomingSessionId = context.Request.Cookies[opts.RefreshCookieName];

            if (string.IsNullOrEmpty(incomingSessionId))
                return Results.Unauthorized();

            var AuthStackSession = await sessions.GetAsync(incomingSessionId);
            if (AuthStackSession is null)
                return Results.Unauthorized();

            // RFC 6819 §5.2.2.3: a rotated-tombstone appearing here means the old cookie was
            // replayed after rotation — which implies theft. Cascade-revoke all user sessions so
            // neither the attacker nor the real user retains a valid session; both must re-authenticate.
            if (AuthStackSession.IsRotated)
            {
                await sessions.DeleteAllForUserAsync(AuthStackSession.UserId);
                DeleteRefreshCookie(context, opts, prefix);
                return Results.Unauthorized();
            }

            // Note: DynamoDB TTL eviction may have up to ~48h lag; we enforce expiry at the application level
            // to ensure immediate revocation. InMemory store is redundant but harmless.
            if (!DateTimeOffset.TryParse(AuthStackSession.ExpiresAt, out var expiresAt) || expiresAt < DateTimeOffset.UtcNow)
            {
                await sessions.DeleteAsync(incomingSessionId);
                return Results.Unauthorized();
            }

            var AuthStackIdentity = await users.GetAsync(AuthStackSession.UserId);
            if (AuthStackIdentity is null)
                return Results.Unauthorized();

            // Rotate: atomically claim the session via CAS. A false return means a concurrent /refresh
            // request already rotated this session — the winning request already set the new cookie,
            // so the client will retry with it. Return 401 without creating a second new session.
            if (!await sessions.MarkRotatedAsync(incomingSessionId))
                return Results.Unauthorized();

            var newSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(AuthStackIdentity.UserId, newSessionId, AuthStackSession.Provider);

            AppendRefreshCookie(context, opts, newSessionId, prefix);
            var refreshedAccessToken = auth.IssueAccessToken(AuthStackIdentity);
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

        // Extension flow endpoints — only registered when Extension flow is enabled
        var flows = app.ServiceProvider.GetRequiredService<IOptions<AuthStackOptions>>().Value.Flows;
        if (flows.HasFlag(AuthFlows.Extension))
        {
            group.MapGet("ext-connect", async (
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
                await authStates.CreateAsync(state);
                var internalState = auth.CreateStateToken(provider, extState: state, csrfHash: HashCsrfToken(csrfToken), oidcNonce: extOidcNonce);
                var callbackUri = BuildCallbackUri(options.Value, request, prefix);
                return Results.Redirect(oauthProvider.BuildAuthorizationUrl(callbackUri, internalState, extOidcNonce));
        // Note: /exchange is always registered (not flow-conditional) because it's used by both flows:
        // - Web flow: one-time nonce exchange for tokens at callback
        // - Extension flow: extension polls for pending auth state
            });
        }

        group.MapGet("exchange", async (
            string state,
            IAuthStackStateStore authStates,
            IAuthStackIdentityStore users,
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
                return Results.Ok(new { status = "registration_required", email = authState.Email, displayName = authState.DisplayName });
            }

            // Extension flow polling — OAuth not yet complete
            if (authState.UserId is null || authState.SessionId is null)
                return Results.Ok(new { status = "pending" });

            // Completed — issue tokens
            var identity = await users.GetAsync(authState.UserId);
            if (identity is null)
                return Results.Problem(statusCode: 500, title: "Identity not found after OAuth.");

            var accessToken = auth.IssueAccessToken(identity);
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
            IAuthStackIdentityStore users,
            IAuthStackSessionStore sessions,
            IAuthStackStateStore authStates,
            IAuthStackHooks hooks,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            if (string.IsNullOrWhiteSpace(body.State))
                return Results.BadRequest(new { error = "token_invalid", message = "state is required." });

            if (string.IsNullOrWhiteSpace(body.DisplayName))
                return Results.BadRequest(new { error = "validation_error", message = "displayName is required." });

            var authState = await authStates.GetAsync(body.State);
            if (authState is null || authState.Email is null || authState.Provider is null)
                return Results.BadRequest(new { error = "token_invalid", message = "Registration state not found or expired." });

            // Race condition: concurrent submission — treat as sign-in if already registered
            var existing = await users.GetByEmailAsync(authState.Email);
            if (existing is not null)
            {
                if (!existing.Providers.Contains(authState.Provider, StringComparer.OrdinalIgnoreCase))
                    existing.Providers.Add(authState.Provider);
                existing.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                await users.SaveAsync(existing);

                var existingHookResult = await hooks.OnSignedInAsync(existing, authState.Provider!, isNew: false);
                var existingSessionId = auth.CreateRefreshToken();
                await sessions.CreateAsync(existing.UserId, existingSessionId, authState.Provider);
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

            var identity = new AuthStackIdentity
            {
                UserId = Guid.NewGuid().ToString("N"),
                Email = authState.Email,
                DisplayName = body.DisplayName.Trim(),
                Providers = [authState.Provider],
                CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
                LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
            };

            try { await users.CreateAsync(identity); }
            catch (InvalidOperationException)
            {
                return Results.Conflict(new { error = "registration_conflict", message = "An account with this email already exists." });
            }

            var newHookResult = await hooks.OnSignedInAsync(identity, authState.Provider!, isNew: true);
            var newSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(identity.UserId, newSessionId, authState.Provider);
            await authStates.DeleteAsync(body.State);

            context.Response.Headers.CacheControl = "no-store";
            AppendRefreshCookie(context, options.Value, newSessionId, prefix);
            var newAt = auth.IssueAccessToken(identity);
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
        var baseUrl = string.IsNullOrEmpty(options.CallbackBaseUrl)
            ? $"{request.Scheme}://{request.Host}"
            : options.CallbackBaseUrl;
        return $"{baseUrl}/{prefix.Trim('/')}/callback";
    }

    private static string BuildFrontendBase(AuthStackOptions options, HttpRequest request)
    {
        if (!string.IsNullOrEmpty(options.FrontendUrl)) return options.FrontendUrl;
        if (!string.IsNullOrEmpty(options.CallbackBaseUrl)) return options.CallbackBaseUrl;
        return $"{request.Scheme}://{request.Host}";
    }

    private static void AppendRefreshCookie(HttpContext ctx, AuthStackOptions opts, string token, string prefix) =>
        ctx.Response.Cookies.Append(opts.RefreshCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = $"/{prefix.Trim('/')}/",
            MaxAge = TimeSpan.FromDays(opts.RefreshTokenDays),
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

    private static AuthStackIdentity NewIdentity(AuthStackUserInfo info, string provider) => new()
    {
        UserId = Guid.NewGuid().ToString("N"),
        Email = info.Email,
        DisplayName = info.DisplayName,
        Providers = [provider],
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
            // Scoped to the callback path — no other endpoint should read this cookie.
            Path = $"/{prefix.Trim('/')}/callback",
            MaxAge = TimeSpan.FromMinutes(10),
        });

    private static void DeleteCsrfCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
        ctx.Response.Cookies.Delete(opts.StateCsrfCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = $"/{prefix.Trim('/')}/callback",
        });
}
