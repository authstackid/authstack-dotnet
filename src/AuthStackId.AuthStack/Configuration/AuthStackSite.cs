using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>A site the app signs in on: where a sign-in begun on it is sent back to, and where its
/// provider callback is.</summary>
/// <remarks>
/// An app on one site has one, from <see cref="AuthStackOptions.FrontendUrl"/> and
/// <see cref="AuthStackOptions.BackendUrl"/>, and every request is on it, whatever its host, as before
/// sites existed. An app on several lists them in <see cref="AuthStackOptions.Sites"/>, and a request is
/// on the one whose backend origin is the address the browser used. Both addresses always come from
/// configuration: the request only chooses among them.
/// </remarks>
/// <param name="FrontendUrl">The site's frontend, or empty to use <paramref name="BackendUrl"/>.</param>
/// <param name="BackendUrl">The site's address for AuthStack's routes.</param>
internal sealed record AuthStackSite(string FrontendUrl, string BackendUrl)
{
    /// <summary>Where a sign-in on this site ends and its magic links open: its frontend, or its backend
    /// when the frontend is unset.</summary>
    public string FrontendBase => string.IsNullOrEmpty(FrontendUrl) ? BackendUrl : FrontendUrl;

    /// <summary>Every site the app signs in on.</summary>
    public static IReadOnlyList<AuthStackSite> All(AuthStackOptions options) =>
        options.Sites.Count > 0
            ? options.Sites.Select(site => new AuthStackSite(site.FrontendUrl, site.BackendUrl)).ToList()
            : [new AuthStackSite(options.FrontendUrl, options.BackendUrl)];

    /// <summary>The site a request was made on, or null when the app lists its sites and none is at the
    /// request's address, which is then logged with the setting to fix.</summary>
    /// <param name="context">The request, whose scheme and host are the address the browser used, once
    /// the app's forwarded-headers middleware has read them behind a proxy.</param>
    /// <param name="options">The configuration that names the sites.</param>
    /// <param name="logger">Where a request on no site is reported.</param>
    public static AuthStackSite? For(HttpContext context, AuthStackOptions options, ILogger logger)
    {
        if (options.Sites.Count == 0)
            return new AuthStackSite(options.FrontendUrl, options.BackendUrl);

        var address = OriginOf(context.Request);
        var match = address is null
            ? null
            : options.Sites.FirstOrDefault(site => string.Equals(
                OriginOf(site.BackendUrl), address, StringComparison.OrdinalIgnoreCase));
        if (match is not null)
            return new AuthStackSite(match.FrontendUrl, match.BackendUrl);

        logger.LogWarning(
            "A request on {Address} is on none of the sites in AuthStackOptions.Sites, so it gets no sign-in link, " +
            "redirect or provider start. Add the site, with that address as its BackendUrl, or behind a proxy set up " +
            "the forwarded headers (X-Forwarded-Host, X-Forwarded-Proto) so the request carries the browser's address.",
            address ?? "(no host)");
        return null;
    }

    /// <summary>The origin of a configured URL, written as a browser compares it: lower-case, and without
    /// the scheme's default port.</summary>
    internal static string? OriginOf(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) : null;

    /// <summary>The origin a request was made on, or null for a request with no usable host.</summary>
    private static string? OriginOf(HttpRequest request) =>
        request.Host.HasValue ? OriginOf(UriHelper.BuildAbsolute(request.Scheme, request.Host)) : null;
}
