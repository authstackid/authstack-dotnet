using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>Puts <c>X-AuthStack</c> on every response of AuthStack's routes, and adds it to
/// <c>Access-Control-Expose-Headers</c> so a page on another origin can read it.</summary>
/// <remarks>
/// <para>
/// Two pieces make it work. The routes mark each request they serve, errors and redirects included
/// (<see cref="WithLicenseHeader{TBuilder}"/>). <see cref="LicenseHeaderMiddleware"/>, which a startup
/// filter puts in front of everything the app configures, writes the headers as the response starts.
/// It has to sit in front: ASP.NET Core's CORS middleware sets <c>Access-Control-Expose-Headers</c> as
/// the response starts too, and callbacks run last-registered first, so only a callback registered
/// before the app's own middleware is the last word on what the response says.
/// </para>
/// <para>
/// <c>X-AuthStack</c> is part of the attribution, which the license (13.2) says may not be altered,
/// removed or hidden, which is why the value is written at the very end, over whatever the app put
/// there. The expose header goes with it so a page on another origin can read it.
/// </para>
/// </remarks>
internal static class LicenseHeader
{
    /// <summary>The response header that carries the license state.</summary>
    public const string Name = "X-AuthStack";

    /// <summary>The <see cref="HttpContext.Items"/> key under which a route says the request is its own.</summary>
    internal const string ItemKey = "AuthStackId.AuthStack.License";

    /// <summary>Marks every request that <paramref name="routes"/> serves, those of its nested groups
    /// included, as one whose response carries the license header.</summary>
    /// <typeparam name="TBuilder">The kind of route group.</typeparam>
    /// <param name="routes">The group AuthStack's routes are mapped in.</param>
    /// <param name="license">Says which value the header carries.</param>
    /// <returns><paramref name="routes"/>, for chaining.</returns>
    public static TBuilder WithLicenseHeader<TBuilder>(this TBuilder routes, AuthStackLicense license)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(license);

        // Finally rather than Add: for a route handler the request delegate is built after the
        // conventions have run, and a finally convention sees the delegate that will serve it.
        routes.Finally(endpoint =>
        {
            var inner = endpoint.RequestDelegate;
            if (inner is null)
                return;

            endpoint.RequestDelegate = context =>
            {
                context.Items[ItemKey] = license;
                return inner(context);
            };
        });

        return routes;
    }

    /// <summary>Writes the license headers on a response that a route of AuthStack's served.</summary>
    /// <param name="context">The request whose response is starting.</param>
    internal static void Apply(HttpContext context)
    {
        if (context.Items[ItemKey] is not AuthStackLicense license)
            return;

        var headers = context.Response.Headers;
        headers[Name] = license.HeaderValue;
        headers[HeaderNames.AccessControlExposeHeaders] = Exposing(headers[HeaderNames.AccessControlExposeHeaders]);
    }

    /// <summary>The value of <c>Access-Control-Expose-Headers</c> with <see cref="Name"/> in it: what
    /// the app's CORS policy already exposes, kept, and the header added when it isn't there. A
    /// <c>*</c> doesn't stand for it, since a request that sends cookies reads that as a header
    /// literally named <c>*</c>.</summary>
    private static string Exposing(IEnumerable<string?> current)
    {
        var listed = current
            .SelectMany(value => (value ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();

        if (!listed.Contains(Name, StringComparer.OrdinalIgnoreCase))
            listed.Add(Name);

        return string.Join(", ", listed);
    }
}
