using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>Registers the callback that writes the license headers as the response starts, first of
/// everything in the app's pipeline, so it runs last. See <see cref="LicenseHeader"/>.</summary>
/// <param name="next">The rest of the pipeline.</param>
/// <param name="routes">Where AuthStack's routes are mapped.</param>
internal sealed class LicenseHeaderMiddleware(RequestDelegate next, LicenseHeaderRoutes routes)
{
    /// <summary>Asks for the headers to be written when the response of a request under AuthStack's
    /// routes starts; the callback writes them only if one of the routes served the request.</summary>
    /// <param name="context">The request.</param>
    /// <returns>The rest of the pipeline.</returns>
    public Task InvokeAsync(HttpContext context)
    {
        if (routes.Covers(context.Request.Path))
            context.Response.OnStarting(static state => { LicenseHeader.Apply((HttpContext)state); return Task.CompletedTask; }, context);

        return next(context);
    }
}
