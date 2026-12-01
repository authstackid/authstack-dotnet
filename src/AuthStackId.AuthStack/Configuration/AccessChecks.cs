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
    /// it passes on would look local. A request carrying <c>Forwarded</c>, <c>X-Real-IP</c> or any
    /// <c>X-Forwarded-*</c> header came through a proxy, and is refused. So is one carrying an
    /// <c>X-Original-*</c> header: ASP.NET Core's forwarded-headers middleware takes off the
    /// <c>X-Forwarded-*</c> headers it reads and leaves those in their place. A proxy that adds none
    /// of them can't be told apart, so don't rely on this check behind one.</remarks>
    public static ValueTask<bool> LocalRequestsOnly(HttpContext ctx) =>
        ValueTask.FromResult(
            IPAddress.IsLoopback(ctx.Connection.RemoteIpAddress ?? IPAddress.None)
            && !ctx.Request.Headers.Keys.Any(IsProxyHeader));

    private static bool IsProxyHeader(string name) =>
        name.Equals("Forwarded", StringComparison.OrdinalIgnoreCase)
        || name.Equals("X-Real-IP", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("X-Original-", StringComparison.OrdinalIgnoreCase);
}
