using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Builds the frontend URL every browser sign-in ends on: the callback route, with
/// <c>?nonce=</c> after a sign-in or <c>?error=</c> after a failed one.</summary>
/// <remarks>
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
    /// <summary>The callback route with the nonce the frontend redeems at /exchange.</summary>
    internal static string Success(AuthStackOptions options, string nonce) =>
        Build(options, [KeyValuePair.Create<string, string?>("nonce", nonce)]);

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
        var frontendBase = string.IsNullOrEmpty(options.FrontendUrl) ? options.BackendUrl : options.FrontendUrl;
        var hash = options.UseHashCallback ? "/#" : string.Empty;
        return $"{frontendBase}{hash}{options.FrontendCallbackPath}{QueryString.Create(query)}";
    }
}
