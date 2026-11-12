using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The cookies the sign-in routes set and clear: the refresh cookie, the access token's,
/// the CSRF cookie that binds an OAuth callback to its browser, and the one that binds a pending
/// registration.</summary>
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
        $"{opts.StateCsrfCookieName}_" +
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(stateNonce)))[..CsrfCookieSuffixLength].ToLowerInvariant();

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
