using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>A 302 to a URL that carries a secret, which writes no log line of its own.</summary>
/// <remarks>
/// <c>Results.Redirect</c> logs "Executing RedirectResult, redirecting to {Destination}" at Information,
/// with the whole URL in it, fragment included: a host that lets Microsoft.AspNetCore log at that
/// level would write the nonce out. This sets the status and the <c>Location</c> header and nothing
/// else. A redirect with no secret in it, such as one that names an error code, can use
/// <c>Results.Redirect</c>.
/// </remarks>
internal sealed class SecretRedirect(string location) : IResult
{
    public Task ExecuteAsync(HttpContext httpContext)
    {
        httpContext.Response.Redirect(location);
        return Task.CompletedTask;
    }
}
