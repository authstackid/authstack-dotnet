namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Builds the paths that cookies and callback URLs name from the route prefix. An empty prefix
/// is allowed (the routes then sit at the root), and joining it by hand gave <c>//oauth/callback</c>: a
/// cookie path no request matches and a redirect URI no provider has registered.</summary>
internal static class RoutePath
{
    /// <summary>The absolute path of <paramref name="rest"/> under the prefix: <c>/authstack/oauth/callback</c>,
    /// or <c>/oauth/callback</c> with an empty prefix. With no <paramref name="rest"/> it is the prefix
    /// itself with a trailing slash, <c>/authstack/</c>, or <c>/</c>.</summary>
    internal static string Of(string prefix, string rest = "")
    {
        var trimmed = prefix.Trim('/');
        return trimmed.Length == 0 ? $"/{rest}" : $"/{trimmed}/{rest}";
    }
}
