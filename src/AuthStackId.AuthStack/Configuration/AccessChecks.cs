using System.Net;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Ready-made AllowAccess predicates for AuthStackBuilder.AddAdmin.</summary>
public static class AccessChecks
{
    /// <summary>Allows only requests from the local machine. For apps with no sign-in of their own,
    /// where the admin area is reached by an operator on the box — an SSH tunnel or a dev box —
    /// rather than through the app's own access control.</summary>
    /// <remarks>A reverse proxy on the same machine connects from loopback too, so every request
    /// it passes on would look local. A request carrying <c>X-Forwarded-For</c> or
    /// <c>Forwarded</c> came through a proxy, and is refused. A proxy that adds neither header can't
    /// be told apart, so don't rely on this check behind one.</remarks>
    public static ValueTask<bool> LocalRequestsOnly(HttpContext ctx) =>
        ValueTask.FromResult(
            IPAddress.IsLoopback(ctx.Connection.RemoteIpAddress ?? IPAddress.None)
            && !ctx.Request.Headers.ContainsKey("X-Forwarded-For")
            && !ctx.Request.Headers.ContainsKey("Forwarded"));
}
