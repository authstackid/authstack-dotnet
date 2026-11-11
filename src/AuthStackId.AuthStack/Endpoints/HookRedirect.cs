using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Lets through the destination a sign-in hook chose only when a browser may be sent there.</summary>
/// <remarks>
/// <para>
/// <c>OnSignedInAsync</c> can return <see cref="AuthStackResult.Redirect"/>, and the frontend navigates
/// to it on its own. The hook is the app's own code, but it often builds the URL from something the
/// person supplied, such as an invitation link or a <c>returnTo</c> parameter, and a URL on any other
/// site would be a phishing page one click after a genuine sign-in. So the backend checks it, as the
/// redesign requires, and the frontend checks it again.
/// </para>
/// <para>
/// A URL passes when it is a path on the app (starts with one <c>/</c>), or an absolute http or https
/// URL on the frontend's own origin (<see cref="AuthStackOptions.FrontendUrl"/>) or one listed in
/// <see cref="AuthStackOptions.RedirectOrigins"/>. Anything else is dropped, so the person lands where
/// the frontend's <c>redirects.signedIn</c> sends them, and the app learns why from a warning in its
/// log.
/// </para>
/// </remarks>
internal static class HookRedirect
{
    /// <summary>The destination the hook chose, or null when it chose none or chose one that fails the check.</summary>
    /// <param name="result">What <c>OnSignedInAsync</c> returned.</param>
    /// <param name="options">The configuration that names the origins allowed.</param>
    /// <param name="logger">Where the refusal is reported.</param>
    public static string? Of(AuthStackResult result, AuthStackOptions options, ILogger logger)
    {
        var url = result.RedirectUrl;
        if (string.IsNullOrEmpty(url))
            return null;

        if (IsPathOnTheApp(url) || IsOnAllowedOrigin(url, options))
            return url;

        // The URL is not logged: a hook may put a token or an address in it. Its origin says which
        // setting to add, if it was meant.
        logger.LogWarning(
            "The OnSignedInAsync hook returned a redirect URL that is not a path on the app and not on an allowed origin, so it is ignored. "
            + "Origin: {Origin}. Allow an origin of your own with AuthStack:RedirectOrigins.",
            Uri.TryCreate(url, UriKind.Absolute, out var parsed) ? parsed.GetLeftPart(UriPartial.Authority) : "(not an absolute URL)");
        return null;
    }

    /// <summary>A path on the app: one leading slash, and nothing a browser reads differently from what
    /// it looks like. <c>//host</c> and <c>/\host</c> are a host to a browser, and a tab or newline is
    /// dropped before it parses, so <c>/&lt;tab&gt;/host</c> is <c>//host</c> too.</summary>
    private static bool IsPathOnTheApp(string url) =>
        url[0] == '/'
        && (url.Length == 1 || url[1] is not ('/' or '\\'))
        && !HasControlOrBackslash(url);

    private static bool IsOnAllowedOrigin(string url, AuthStackOptions options)
    {
        if (HasControlOrBackslash(url)
            || !Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https")
            || uri.UserInfo.Length > 0)
            return false;

        var origin = uri.GetLeftPart(UriPartial.Authority);
        return AllowedOrigins(options).Any(allowed => string.Equals(allowed, origin, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The frontend's own origin, then the ones listed, each as <c>scheme://host[:port]</c>.</summary>
    private static IEnumerable<string> AllowedOrigins(AuthStackOptions options)
    {
        var frontend = string.IsNullOrEmpty(options.FrontendUrl) ? options.BackendUrl : options.FrontendUrl;
        foreach (var configured in options.RedirectOrigins.Prepend(frontend))
        {
            if (Uri.TryCreate(configured, UriKind.Absolute, out var uri))
                yield return uri.GetLeftPart(UriPartial.Authority);
        }
    }

    private static bool HasControlOrBackslash(string url) =>
        url.Any(c => char.IsControl(c) || c == '\\');
}
