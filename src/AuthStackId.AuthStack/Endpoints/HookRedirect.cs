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
/// site would be a phishing page one click after a genuine sign-in. So the backend checks it before it
/// answers with it, and the frontend checks it again.
/// </para>
/// <para>
/// A URL passes when it is a path on the app (starts with one <c>/</c>), or an absolute http or https
/// URL on the origin of the site the sign-in is on (<see cref="AuthStackSite.FrontendBase"/>). The
/// frontend follows nothing else, so a destination on another origin would only be dropped there, and
/// on an app with several sites, a URL on another of them is dropped too: the session the sign-in made
/// is that site's alone. A sign-in on no site lets through a path only. Anything that fails is dropped,
/// so the person lands where the frontend's <c>redirects.signedIn</c> sends them, and the app learns why
/// from a warning in its log.
/// </para>
/// </remarks>
internal static class HookRedirect
{
    /// <summary>The destination the hook chose, or null when it chose none or chose one that fails the check.</summary>
    /// <param name="result">What <c>OnSignedInAsync</c> returned.</param>
    /// <param name="site">The site the sign-in is on, whose origin is allowed; null for a request on
    /// none of the app's sites.</param>
    /// <param name="logger">Where the refusal is reported.</param>
    public static string? Of(AuthStackResult result, AuthStackSite? site, ILogger logger)
    {
        var url = result.RedirectUrl;
        if (string.IsNullOrEmpty(url))
            return null;

        if (IsPathOnTheApp(url) || IsOnTheSitesOrigin(url, site))
            return url;

        // The URL is not logged: a hook may put a token or an address in it. Its origin says where it
        // pointed.
        logger.LogWarning(
            "The OnSignedInAsync hook returned a redirect URL that is not a path on the app and not on the origin of the site the sign-in is on, so it is ignored. "
            + "Origin: {Origin}.",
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

    /// <summary>An http or https URL on the origin of the site's frontend, compared as a request is matched
    /// to a site: the host in its ASCII form, so <c>bücher.example</c> and <c>xn--bcher-kva.example</c> are
    /// one host, however the configuration and the hook each write it.</summary>
    private static bool IsOnTheSitesOrigin(string url, AuthStackSite? site)
    {
        if (site is null
            || HasControlOrBackslash(url)
            || !Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https")
            || uri.UserInfo.Length > 0)
            return false;

        var siteOrigin = AuthStackSite.OriginOf(site.FrontendBase);
        return siteOrigin is not null && string.Equals(AuthStackSite.OriginOf(url), siteOrigin, StringComparison.Ordinal);
    }

    private static bool HasControlOrBackslash(string url) =>
        url.Any(c => char.IsControl(c) || c == '\\');
}
