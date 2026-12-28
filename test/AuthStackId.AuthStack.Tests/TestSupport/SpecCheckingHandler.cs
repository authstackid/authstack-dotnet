using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit.Sdk;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Checks every response an AuthStack route gives a test against the endpoint contract, so
/// each endpoint test checks the contract too: the status code is one the operation lists, the
/// body matches its schema, and a redirect's <c>?error=</c> is a code the contract has. A response
/// that doesn't fails the test, naming what differs.</summary>
/// <remarks>
/// <para>
/// The server says which route answered in <see cref="RouteHeader"/> (TestWebApp adds the
/// middleware), so the check reads the route template rather than guessing it from the URL, and
/// leaves alone a request no route matched.
/// </para>
/// <para>
/// The admin area is the .NET package's own and not in the contract, so its routes are not checked.
/// A response the contract lists with the <c>X-AuthStack</c> header must carry it, with one of its
/// three values, and expose it to a page on another origin.
/// </para>
/// </remarks>
internal sealed class SpecCheckingHandler(HttpMessageHandler inner, OpenApiSpec spec, string prefix)
    : DelegatingHandler(inner)
{
    // The form the contract gives a setup error's ref: the reference of a SAML attempt.
    private static readonly Regex AttemptReference = new("^[A-Za-z0-9_-]{8}$");

    /// <summary>The response header that carries the route template that answered.</summary>
    public const string RouteHeader = "X-Test-Route";

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var response = await base.SendAsync(request, ct);
        if (!response.Headers.TryGetValues(RouteHeader, out var routes))
            return response;
        response.Headers.Remove(RouteHeader);

        var path = ContractPath(routes.Single(), prefix, spec);
        if (path is null)
            return response;

        var problems = await CheckAsync(request.Method.Method, path, response);
        if (problems.Count > 0)
            throw new XunitException(
                $"{request.Method} {request.RequestUri?.PathAndQuery} answered {(int)response.StatusCode}, " +
                $"which doesn't match the endpoint contract for {request.Method} {path}:\n  " +
                string.Join("\n  ", problems));
        return response;
    }

    /// <summary>The route as the contract writes it, <c>/oauth/callback</c> for
    /// <c>authstack/oauth/callback</c>, or null for a route the contract leaves out. With an empty
    /// prefix AuthStack's routes sit at the root, where an app's own can't be told from them by
    /// their path, so a route counts as AuthStack's only if the contract lists its path. The admin
    /// area is the .NET package's own, so its routes are left out too. SpecRouteCoverageTests goes
    /// by the same rule.</summary>
    internal static string? ContractPath(string route, string prefix, OpenApiSpec spec)
    {
        var trimmed = route.Trim('/');
        var root = prefix.Trim('/');

        string path;
        if (root.Length == 0)
        {
            path = "/" + trimmed;
            if (!spec.HasPath(path))
                return null;
        }
        else if (trimmed.StartsWith(root + "/", StringComparison.Ordinal))
        {
            path = trimmed[root.Length..];
        }
        else
        {
            return null;
        }

        return path == "/admin" || path.StartsWith("/admin/", StringComparison.Ordinal) ? null : path;
    }

    private async Task<List<string>> CheckAsync(string method, string path, HttpResponseMessage response)
    {
        var operation = spec.Find(method, path);
        if (operation is null)
            return [$"the contract has no {method} {path}, but the backend serves it"];
        if (operation.Planned)
            return [$"the contract marks {method} {path} as planned, but the backend serves it"];

        var status = ((int)response.StatusCode).ToString();
        if (!operation.Responses.TryGetValue(status, out var listed)
            && !operation.Responses.TryGetValue("default", out listed))
            return [$"the contract lists {string.Join(", ", operation.Responses.Keys)} for it, not {status}"];

        var problems = new List<string>();
        if (listed.ListsLicenseHeader)
            problems.AddRange(CheckLicenseHeader(response));
        if (listed.SchemaPointer is not null)
            problems.AddRange(await CheckBodyAsync(response, listed.SchemaPointer));
        if (response.Headers.Location is { } location)
            problems.AddRange(CheckRedirect(location));
        return problems;
    }

    /// <summary>The contract requires <c>X-AuthStack</c> on a response that lists it, with one of
    /// the three values it names, and in <c>Access-Control-Expose-Headers</c>.</summary>
    private static IEnumerable<string> CheckLicenseHeader(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("X-AuthStack", out var values))
        {
            yield return "the contract requires an X-AuthStack header, and the response has none";
            yield break;
        }

        var value = values.Single();
        if (value is not ("ok" or "unregistered" or "expired"))
            yield return $"X-AuthStack is '{value}', not ok, unregistered or expired";

        var exposed = response.Headers.TryGetValues("Access-Control-Expose-Headers", out var listed)
            ? string.Join(",", listed).Split(',', StringSplitOptions.TrimEntries)
            : [];
        if (!exposed.Contains("X-AuthStack", StringComparer.OrdinalIgnoreCase))
            yield return "X-AuthStack is not in Access-Control-Expose-Headers, so a page on another origin cannot read it";
    }

    private async Task<IReadOnlyList<string>> CheckBodyAsync(HttpResponseMessage response, string schemaPointer)
    {
        var text = await response.Content.ReadAsStringAsync();
        if (string.IsNullOrEmpty(text))
            return [$"the body is empty, and the contract gives it the schema at {schemaPointer}"];
        if (response.Content.Headers.ContentType?.MediaType is not "application/json")
            return [$"the body is {response.Content.Headers.ContentType?.MediaType ?? "untyped"}, not application/json"];

        JsonElement body;
        try { body = JsonSerializer.Deserialize<JsonElement>(text); }
        catch (JsonException ex) { return [$"the body isn't JSON: {ex.Message}"]; }

        return spec.Validate(body, schemaPointer)
            .Select(p => $"the body {p} (schema {schemaPointer}): {text}")
            .ToList();
    }

    /// <summary>The <c>?error=</c> of a failure redirect is one of the contract's codes, whether it
    /// goes to the frontend or to an extension's redirect URI, and a <c>reason</c> goes only with
    /// <c>provider_setup_error</c>, as one of the contract's reasons. So does a <c>ref</c>, in the
    /// contract's form: 8 letters, digits, <c>-</c> or <c>_</c>.</summary>
    private IEnumerable<string> CheckRedirect(Uri location)
    {
        if (!location.IsAbsoluteUri)
            yield break;
        // In hash routing the query sits after the fragment's path.
        var query = location.Fragment.Contains('?') ? location.Fragment[location.Fragment.IndexOf('?')..] : location.Query;
        var parsed = System.Web.HttpUtility.ParseQueryString(query);
        var code = parsed["error"];
        if (code is not null && !spec.ErrorCodes.Contains(code))
            yield return $"it redirects with ?error={code}, which isn't one of the contract's codes";

        var reason = parsed["reason"];
        if (code == "provider_setup_error" && reason is null)
            yield return "it redirects with provider_setup_error and no reason";
        else if (reason is not null && code != "provider_setup_error")
            yield return $"it redirects with reason={reason} beside ?error={code ?? "(none)"}; only provider_setup_error carries one";
        else if (reason is not null && !spec.SetupReasons.Contains(reason))
            yield return $"it redirects with reason={reason}, which isn't one of the contract's ProviderSetupReason values";

        var reference = parsed["ref"];
        if (reference is not null && code != "provider_setup_error")
            yield return $"it redirects with ref={reference} beside ?error={code ?? "(none)"}; only provider_setup_error carries one";
        else if (reference is not null && !AttemptReference.IsMatch(reference))
            yield return $"it redirects with ref={reference}, which isn't 8 letters, digits, - or _";
    }
}
