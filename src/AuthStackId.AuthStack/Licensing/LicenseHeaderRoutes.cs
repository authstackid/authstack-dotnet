using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>The paths AuthStack's routes are mapped under, so the middleware that writes the
/// license headers leaves every other request of the app alone.</summary>
internal sealed class LicenseHeaderRoutes
{
    private readonly List<PathString> _prefixes = [];

    /// <summary>Records a prefix routes were mapped under. Called as the app starts, before it serves a request.</summary>
    /// <param name="prefix">The route prefix, with or without slashes; empty for routes at the root.</param>
    public void Add(string prefix)
    {
        var path = new PathString("/" + prefix.Trim('/'));
        lock (_prefixes)
            _prefixes.Add(path.Value == "/" ? PathString.Empty : path);
    }

    /// <summary>Whether a request's path is under a prefix AuthStack's routes were mapped under.</summary>
    /// <param name="path">The request's path, without its path base.</param>
    /// <returns>True for a path under any recorded prefix, and for every path once routes sit at the root.</returns>
    public bool Covers(PathString path)
    {
        lock (_prefixes)
            return _prefixes.Any(prefix => path.StartsWithSegments(prefix));
    }
}
