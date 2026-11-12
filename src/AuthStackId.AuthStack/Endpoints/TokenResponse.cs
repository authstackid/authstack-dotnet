using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using Microsoft.AspNetCore.Http;
using static AuthStackId.AuthStack.Endpoints.AuthCookies;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The answer that hands a session to the browser, wherever one is made or renewed: the refresh
/// cookie, and the access token in the body or, with <see cref="AuthStackOptions.UseAccessTokenCookie"/>,
/// in its own cookie. Never cached.</summary>
internal static class TokenResponse
{
    /// <param name="sessionId">The session the refresh cookie carries.</param>
    /// <param name="status"><c>ok</c> where the contract's answer has a status (<c>/exchange</c> and
    /// <c>/magic-link/verify</c>), otherwise null and left out.</param>
    /// <param name="redirectUrl">The hook's destination, or null and left out.</param>
    internal static IResult For(
        HttpContext context, AuthStackOptions options, IAuthService auth, AuthStackUser user, string sessionId,
        string prefix, string? status = null, string? redirectUrl = null)
    {
        var accessToken = auth.IssueAccessToken(user);

        // Prevent caching of tokens by browsers and intermediary proxies
        context.Response.Headers.CacheControl = "no-store";

        AppendRefreshCookie(context, options, sessionId, prefix);
        if (options.UseAccessTokenCookie)
        {
            AppendAccessTokenCookie(context, options, accessToken);
            return ContractResults.Ok(new { status, accessTokenInCookie = true, redirectUrl });
        }
        return ContractResults.Ok(new { status, accessToken, redirectUrl });
    }
}
