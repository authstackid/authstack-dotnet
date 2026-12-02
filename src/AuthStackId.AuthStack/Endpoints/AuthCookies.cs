using System.Globalization;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Services;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The cookies the sign-in routes set and clear: the refresh cookie, the access token's,
/// the CSRF cookies that bind an OAuth or SAML callback to its browser, the marker of a restarted SAML
/// sign-in, and the one that binds a pending registration.</summary>
internal static class AuthCookies
{
    internal static void AppendRefreshCookie(HttpContext ctx, AuthStackOptions opts, string token, string prefix) =>
        ctx.Response.Cookies.Append(opts.RefreshCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
            MaxAge = TimeSpan.FromMinutes(opts.SessionIdleMinutes),
        });

    internal static void DeleteRefreshCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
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

    internal static void DeleteAccessTokenCookie(HttpContext ctx, AuthStackOptions opts) =>
        ctx.Response.Cookies.Delete(opts.AccessTokenCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
        });

    /// <summary>How many hex characters of a hash of a state's id name its CSRF cookie. 16 are 64 bits,
    /// more than enough to keep one browser's concurrent sign-ins apart, and keep the name short.</summary>
    internal const int CsrfCookieSuffixLength = 16;

    /// <summary>The name of the cookie that binds one sign-in's callback to the browser that began it:
    /// <see cref="AuthStackOptions.StateCsrfCookieName"/>, then an underscore and a hash of the id of
    /// the sign-in's state token. One cookie for every sign-in meant a second tab overwrote the first's,
    /// and the first's callback then failed <c>csrf_invalid</c>. The id is base64 with <c>/</c> and
    /// <c>=</c> in it, which a cookie name cannot hold, so its hash is used.</summary>
    internal static string CsrfCookieName(AuthStackOptions opts, string stateNonce) =>
        $"{opts.StateCsrfCookieName}_" + SecretTokens.Sha256Hex(stateNonce)[..CsrfCookieSuffixLength];

    internal static void AppendCsrfCookie(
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

    internal static void DeleteCsrfCookie(HttpContext ctx, AuthStackOptions opts, string stateNonce, string prefix) =>
        ctx.Response.Cookies.Delete(CsrfCookieName(opts, stateNonce), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix, "oauth/callback"),
        });

    /// <summary>How long the marker of a restarted SAML sign-in lasts, from the latest restart: the round
    /// trip to an IdP where the person already has a session takes seconds.</summary>
    internal static readonly TimeSpan SamlRestartLifetime = TimeSpan.FromMinutes(2);

    /// <summary>The path of a SAML provider's callback, the only route its cookies are sent to.</summary>
    internal static string SamlCallbackPath(string prefix, string providerId) =>
        RoutePath.Of(prefix, $"saml/{providerId}/callback");

    /// <summary>Hands the browser the token that binds a SAML request's response to it. Named after the
    /// request's id, as the OAuth cookie is after its state's, and sent only to the provider's callback.</summary>
    /// <remarks>
    /// <c>SameSite=None</c>, unlike the OAuth cookie: the IdP returns the browser with a cross-site form
    /// POST, which carries no Lax cookie, so a Lax one would fail every SAML sign-in with
    /// <c>csrf_missing</c>. A top-level navigation carries a <c>None</c> cookie, a cross-site POST included;
    /// blocking third-party cookies concerns frames and subrequests. <c>None</c> requires <c>Secure</c>.
    /// </remarks>
    internal static void AppendSamlCsrfCookie(
        HttpContext ctx, AuthStackOptions opts, string csrfToken, string requestId, string prefix, string providerId) =>
        ctx.Response.Cookies.Append(CsrfCookieName(opts, requestId), csrfToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None,
            Path = SamlCallbackPath(prefix, providerId),
            MaxAge = TimeSpan.FromMinutes(10),
        });

    internal static void DeleteSamlCsrfCookie(
        HttpContext ctx, AuthStackOptions opts, string requestId, string prefix, string providerId) =>
        ctx.Response.Cookies.Delete(CsrfCookieName(opts, requestId), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None,
            Path = SamlCallbackPath(prefix, providerId),
        });

    /// <summary>The name of the marker a restarted SAML sign-in leaves, so the callback can tell an IdP that
    /// ignores the app's request from a tile click.</summary>
    internal static string SamlRestartCookieName(AuthStackOptions opts) => $"{opts.StateCsrfCookieName}_saml_restart";

    /// <summary>Marks that the callback restarted an unrequested response as a sign-in from the app, with
    /// the number of restarts in a row. Holds no secret, and is cross-site for the same reason as the CSRF
    /// cookie.</summary>
    internal static void AppendSamlRestartCookie(
        HttpContext ctx, AuthStackOptions opts, string prefix, string providerId, int restarts) =>
        ctx.Response.Cookies.Append(SamlRestartCookieName(opts), restarts.ToString(CultureInfo.InvariantCulture), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None,
            Path = SamlCallbackPath(prefix, providerId),
            MaxAge = SamlRestartLifetime,
        });

    /// <summary>The restarts in a row the marker counts, 0 without one. A value this code didn't write
    /// counts as one restart.</summary>
    internal static int SamlRestartsInARow(HttpContext ctx, AuthStackOptions opts) =>
        ctx.Request.Cookies.TryGetValue(SamlRestartCookieName(opts), out var value)
            ? int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var restarts) && restarts > 0
                ? restarts
                : 1
            : 0;

    internal static void DeleteSamlRestartCookie(HttpContext ctx, AuthStackOptions opts, string prefix, string providerId) =>
        ctx.Response.Cookies.Delete(SamlRestartCookieName(opts), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None,
            Path = SamlCallbackPath(prefix, providerId),
        });

    /// <summary>Hands the browser the secret that binds its pending registration to it (RegistrationBinding).
    /// Lax, like the other cookies: the callback is a cross-site top-level navigation, and the cookie is
    /// sent back to /exchange and /register.</summary>
    internal static void AppendRegistrationCookie(HttpContext ctx, AuthStackOptions opts, string binding, string prefix) =>
        ctx.Response.Cookies.Append(opts.RegistrationCookieName, binding, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
            MaxAge = RegistrationBinding.Lifetime,
        });

    internal static void DeleteRegistrationCookie(HttpContext ctx, AuthStackOptions opts, string prefix) =>
        ctx.Response.Cookies.Delete(opts.RegistrationCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = RoutePath.Of(prefix),
        });
}
