using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>Puts <see cref="LicenseHeaderMiddleware"/> in front of everything the app configures,
/// without the app calling anything: the <c>X-AuthStack</c> header is part of the attribution the
/// license (13.2) has the software show.</summary>
internal sealed class LicenseHeaderStartupFilter : IStartupFilter
{
    /// <summary>Wraps the app's own pipeline.</summary>
    /// <param name="next">The app's configuration of its pipeline.</param>
    /// <returns>The configuration with the middleware first.</returns>
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) =>
        app =>
        {
            app.UseMiddleware<LicenseHeaderMiddleware>();
            next(app);
        };
}
