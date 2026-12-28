using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Compares the routes an app maps with the operations of the endpoint contract, both ways:
/// every operation the contract has is mapped, unless it is marked planned, and every route under the
/// prefix is in the contract, unless the contract leaves it out, as it does the admin area
/// (<see cref="SpecCheckingHandler.ContractPath"/>).</summary>
internal static class RouteCoverage
{
    /// <summary>The method and route template of each route an app maps, such as
    /// <c>GET /authstack/oauth/login</c>. A route that takes any method, with no method metadata or
    /// an empty list of methods, has <c>*</c>.</summary>
    public static IReadOnlyList<(string Method, string Route)> Of(IEnumerable<RouteEndpoint> endpoints) =>
        endpoints
            .SelectMany(endpoint =>
                (endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods is { Count: > 0 } methods ? methods : ["*"])
                .Select(method => (method.ToUpperInvariant(), endpoint.RoutePattern.RawText ?? string.Empty)))
            .ToList();

    /// <summary>What differs between the contract and the routes mapped under <paramref name="prefix"/>,
    /// one line each, naming the method and the path as the contract writes it; empty when they
    /// match. A contract with no operations, or no route under the prefix, differs too, so the
    /// comparison can't pass by finding nothing.</summary>
    public static IReadOnlyList<string> Compare(
        OpenApiSpec spec, IEnumerable<(string Method, string Route)> mapped, string prefix)
    {
        var problems = new List<string>();
        if (spec.Operations.Count == 0)
            problems.Add("The contract lists no operations, so there is nothing to compare the routes with.");

        var served = new HashSet<(string Method, string Path)>();
        foreach (var (method, route) in mapped)
        {
            if (SpecCheckingHandler.ContractPath(route, prefix, spec) is { } path)
                served.Add((method, path));
        }
        if (served.Count == 0)
            problems.Add($"The app maps no route under /{prefix} that the contract covers, so there is nothing to compare it with.");

        foreach (var operation in spec.Operations)
        {
            var isServed = served.Contains((operation.Method, operation.Path));
            if (!isServed && !operation.Planned)
                problems.Add($"{operation.Method} {operation.Path} is in the contract, and the app doesn't map it.");
            else if (isServed && operation.Planned)
                problems.Add($"{operation.Method} {operation.Path} is mapped, and the contract still marks it x-status: planned.");
        }

        foreach (var (method, path) in served.OrderBy(r => r.Path, StringComparer.Ordinal).ThenBy(r => r.Method, StringComparer.Ordinal))
        {
            if (spec.Find(method, path) is null)
                problems.Add(
                    $"{method} {path} is mapped under /{prefix}, and the contract doesn't list it. " +
                    $"Only the admin area, under /{prefix}/admin, is left out of the contract.");
        }

        return problems;
    }
}
