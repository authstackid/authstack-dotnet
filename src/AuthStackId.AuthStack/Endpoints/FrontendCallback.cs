using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Builds the frontend URLs a browser sign-in passes through: the callback route, with
/// <c>nonce</c> after a sign-in or <c>?error=</c> after a failed one, and the same route as a magic
/// link's target, with <c>token</c>.</summary>
/// <remarks>
/// <para>
/// A secret goes in the URL fragment, which a browser never sends to a server, so it is in no request
/// log and no access log of the host that serves the frontend: <c>/auth/callback#nonce=…</c>, or after
/// the hash with <see cref="AuthStackOptions.UseHashCallback"/>, <c>/#/auth/callback?nonce=…</c>. An
/// error code names nothing secret, so it stays in the query string, where a refresh of the page
/// keeps it.
/// </para>
/// <para>
/// The address comes from configuration only, never the request's Host header, which whoever sends
/// the request controls: <see cref="AuthStackOptions.FrontendUrl"/>, or
/// <see cref="AuthStackOptions.BackendUrl"/> when that is empty, then
/// <see cref="AuthStackOptions.FrontendCallbackPath"/>. Startup refuses a setup with neither base
/// (AuthStackOptionsValidator), so this cannot become an open redirector.
/// </para>
/// <para>
/// Only an error code and, where it is useful, a provider id travel in a failure URL — never an
/// exception message. Free text in a query string that a page then renders is a way for anyone
/// to put their own words on the application's own domain, and a sign-in failure screen is
/// exactly where someone would want to. The wording for each code lives in authstack-ui.
/// </para>
/// </remarks>
internal static class FrontendCallback
{
    /// <summary>The callback route with the nonce the frontend redeems at /exchange, in the fragment.</summary>
    internal static string Success(AuthStackOptions options, string nonce) =>
        WithSecret(options, "nonce", nonce);

    /// <summary>The callback route a magic link in an email opens, with the token in the fragment. The
    /// page posts the token to /magic-link/verify.</summary>
    internal static string MagicLink(AuthStackOptions options, string token) =>
        WithSecret(options, "token", token);

    /// <summary>The callback route reporting a failed sign-in.</summary>
    /// <param name="provider">The provider to name, or null when there is none to name or the id
    /// came from the request rather than from a resolved provider.</param>
    internal static string Failure(AuthStackOptions options, string code, string? provider = null) =>
        Build(options, FailureQuery(code, provider));

    /// <summary>The <c>error</c> and, when given, <c>provider</c> pairs a failure carries, for the
    /// frontend and for an extension's redirect URI alike.</summary>
    internal static List<KeyValuePair<string, string?>> FailureQuery(string code, string? provider)
    {
        var pairs = new List<KeyValuePair<string, string?>>
        {
            KeyValuePair.Create<string, string?>("error", code)
        };
        if (provider is not null)
            pairs.Add(KeyValuePair.Create<string, string?>("provider", provider));
        return pairs;
    }

    private static string Build(AuthStackOptions options, IEnumerable<KeyValuePair<string, string?>> query)
    {
        var hash = options.UseHashCallback ? "/#" : string.Empty;
        return $"{FrontendBase(options)}{hash}{options.FrontendCallbackPath}{QueryString.Create(query)}";
    }

    /// <summary>The callback route with one secret value. With hash routing the whole route is already
    /// after the <c>#</c>, so the value follows its <c>?</c>; otherwise the value is the fragment itself.</summary>
    private static string WithSecret(AuthStackOptions options, string name, string value)
    {
        var pair = QueryString.Create(name, value);
        return options.UseHashCallback
            ? $"{FrontendBase(options)}/#{options.FrontendCallbackPath}{pair}"
            : $"{FrontendBase(options)}{options.FrontendCallbackPath}#{pair.Value![1..]}";
    }

    internal static string FrontendBase(AuthStackOptions options) =>
        string.IsNullOrEmpty(options.FrontendUrl) ? options.BackendUrl : options.FrontendUrl;
}
