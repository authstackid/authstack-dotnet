using System.Net;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Ready-made AllowAccess predicates for AuthStackBuilder.AddAdmin.</summary>
public static class AccessChecks
{
    /// <summary>Allows only requests from the local machine. For apps with no sign-in of their own,
    /// where the admin area is reached by an operator on the box — an SSH tunnel or a dev box —
    /// rather than through the app's own access control.</summary>
    public static ValueTask<bool> LocalRequestsOnly(HttpContext ctx) =>
        ValueTask.FromResult(IPAddress.IsLoopback(ctx.Connection.RemoteIpAddress ?? IPAddress.None));
}
