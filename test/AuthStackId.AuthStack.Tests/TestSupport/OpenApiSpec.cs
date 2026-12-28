using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Json.Schema;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>The endpoint contract, <c>spec/openapi.yaml</c> in the authstack repo, read for the tests:
/// its operations, the responses each one lists, and their body schemas to validate against.</summary>
/// <remarks>
/// <para>
/// The file is found through <c>AUTHSTACK_SPEC_PATH</c> when that is set, or else by looking upwards
/// from the test assembly for <c>spec/openapi.yaml</c>, which finds it in the authstack repo this one
/// sits in on a developer's machine (<c>authstack/repos/authstack-dotnet</c>).
/// </para>
/// <para>
/// Without it, a local run checks nothing against it, and a CI run (<c>CI=true</c>) fails rather
/// than run the endpoint tests unchecked. CI checks the spec out at the commit its workflow pins and
/// sets <c>AUTHSTACK_SPEC_PATH</c>.
/// </para>
/// </remarks>
public sealed partial class OpenApiSpec
{
    private const string PathVariable = "AUTHSTACK_SPEC_PATH";

    // Any absolute URI does: it only names the document so a $ref inside it can be resolved.
    private static readonly Uri DocumentUri = new("https://spec.authstack.test/openapi.json");

    private static readonly Lazy<OpenApiSpec?> FromDisk = new(LoadFromDisk);

    private static readonly string[] Methods = ["get", "put", "post", "delete", "patch", "head", "options"];

    private readonly BuildOptions _buildOptions;
    private readonly ConcurrentDictionary<string, JsonSchema> _schemas = new();

    private OpenApiSpec(JsonElement document)
    {
        Document = document;

        var registry = new SchemaRegistry();
        registry.Register(DocumentUri, new JsonElementBaseDocument(document, DocumentUri));
        _buildOptions = new BuildOptions { SchemaRegistry = registry };

        Operations = ReadOperations(document);
        ErrorCodes = ReadErrorCodes(document);
        SetupReasons = ReadEnum(document, "/components/schemas/ProviderSetupReason/enum");
    }

    /// <summary>The spec on disk, or null where it isn't found. Throws when <c>AUTHSTACK_SPEC_PATH</c>
    /// names a file that isn't there, and in CI when it isn't found.</summary>
    public static OpenApiSpec? Current => FromDisk.Value;

    /// <summary>The whole document, as JSON.</summary>
    public JsonElement Document { get; }

    /// <summary>Every operation the spec lists.</summary>
    public IReadOnlyList<SpecOperation> Operations { get; }

    /// <summary>The codes <c>ErrorResponse.error</c> allows: those a body or a redirect's
    /// <c>?error=</c> may carry.</summary>
    public IReadOnlySet<string> ErrorCodes { get; }

    /// <summary>The values <c>ProviderSetupReason</c> allows: those a <c>provider_setup_error</c>
    /// redirect's <c>reason</c> may carry.</summary>
    public IReadOnlySet<string> SetupReasons { get; }

    /// <summary>Reads a spec from its YAML text.</summary>
    public static OpenApiSpec Parse(string yaml)
    {
        var stream = new YamlStream();
        stream.Load(new StringReader(yaml));
        var node = ToJson(stream.Documents[0].RootNode);
        return new OpenApiSpec(JsonSerializer.SerializeToElement(node));
    }

    /// <summary>The operation for a method and a path as the spec writes it, such as
    /// <c>/passkey/devices/{credentialId}</c>, or null when the spec has none.</summary>
    public SpecOperation? Find(string method, string path) =>
        Operations.FirstOrDefault(o =>
            o.Method.Equals(method, StringComparison.OrdinalIgnoreCase) && o.Path == path);

    /// <summary>Whether the spec has any operation on a path as it writes it.</summary>
    public bool HasPath(string path) => Operations.Any(o => o.Path == path);

    /// <summary>Validates a body against the schema at a JSON Pointer into the document, and returns
    /// what doesn't match, empty when it all does.</summary>
    public IReadOnlyList<string> Validate(JsonElement body, string schemaPointer)
    {
        var schema = _schemas.GetOrAdd(schemaPointer, pointer =>
            JsonSchema.FromText(
                JsonSerializer.Serialize(new Dictionary<string, string> { ["$ref"] = $"{DocumentUri}#{EscapeFragment(pointer)}" }),
                _buildOptions));

        var results = schema.Evaluate(body, new EvaluationOptions { OutputFormat = OutputFormat.List });
        if (results.IsValid)
            return [];

        var problems = (results.Details ?? [])
            .Where(d => d.Errors is { Count: > 0 })
            .SelectMany(d => d.Errors!.Values.Select(e => $"at '{d.InstanceLocation}': {e}"))
            .Distinct()
            .ToList();
        return problems.Count > 0 ? problems : ["the body doesn't match the schema"];
    }

    private static OpenApiSpec? LoadFromDisk()
    {
        var configured = Environment.GetEnvironmentVariable(PathVariable);
        if (!string.IsNullOrEmpty(configured))
        {
            if (!File.Exists(configured))
                throw new InvalidOperationException(
                    $"{PathVariable} is '{configured}', and there is no file there.");
            return Parse(File.ReadAllText(configured));
        }

        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "spec", "openapi.yaml");
            if (File.Exists(candidate))
                return Parse(File.ReadAllText(candidate));
        }

        if (Environment.GetEnvironmentVariable("CI") == "true")
            throw new InvalidOperationException(
                $"The endpoint contract isn't here, and CI must check every endpoint test against it: " +
                $"check out spec/openapi.yaml from authstackid/authstack and set {PathVariable} to it.");

        return null;
    }

    private static List<SpecOperation> ReadOperations(JsonElement document)
    {
        var operations = new List<SpecOperation>();
        if (!document.TryGetProperty("paths", out var paths))
            return operations;

        foreach (var path in paths.EnumerateObject())
        {
            foreach (var method in path.Value.EnumerateObject().Where(m => Methods.Contains(m.Name)))
            {
                var planned = method.Value.TryGetProperty("x-status", out var status)
                    && status.ValueKind == JsonValueKind.String
                    && status.GetString() == "planned";

                var responses = new Dictionary<string, SpecResponse>();
                if (method.Value.TryGetProperty("responses", out var listed))
                {
                    foreach (var response in listed.EnumerateObject())
                    {
                        var pointer = $"/paths/{EscapeToken(path.Name)}/{method.Name}/responses/{EscapeToken(response.Name)}";
                        responses[response.Name] = new SpecResponse(
                            response.Name, JsonSchemaPointer(document, pointer), ListsHeader(document, pointer, "X-AuthStack"));
                    }
                }

                operations.Add(new SpecOperation(method.Name.ToUpperInvariant(), path.Name, planned, responses));
            }
        }
        return operations;
    }

    /// <summary>Whether a response lists a header, following a response <c>$ref</c>.</summary>
    private static bool ListsHeader(JsonElement document, string responsePointer, string header)
    {
        var response = Resolve(document, responsePointer);
        if (response.TryGetProperty("$ref", out var reference))
            response = Resolve(document, reference.GetString()!.TrimStart('#'));

        return response.TryGetProperty("headers", out var headers) && headers.TryGetProperty(header, out _);
    }

    /// <summary>The pointer to a response's <c>application/json</c> schema, following a response
    /// <c>$ref</c> such as <c>#/components/responses/ServerError</c>; null when it has no body.</summary>
    private static string? JsonSchemaPointer(JsonElement document, string responsePointer)
    {
        var response = Resolve(document, responsePointer);
        if (response.TryGetProperty("$ref", out var reference))
        {
            responsePointer = reference.GetString()!.TrimStart('#');
            response = Resolve(document, responsePointer);
        }

        return response.TryGetProperty("content", out var content)
            && content.TryGetProperty("application/json", out var json)
            && json.TryGetProperty("schema", out _)
            ? $"{responsePointer}/content/application~1json/schema"
            : null;
    }

    private static HashSet<string> ReadErrorCodes(JsonElement document) =>
        ReadEnum(document, "/components/schemas/ErrorResponse/properties/error/enum");

    private static HashSet<string> ReadEnum(JsonElement document, string pointer)
    {
        var values = Resolve(document, pointer);
        return values.ValueKind == JsonValueKind.Array
            ? values.EnumerateArray().Select(c => c.GetString()!).ToHashSet()
            : [];
    }

    private static JsonElement Resolve(JsonElement document, string pointer)
    {
        var current = document;
        foreach (var token in pointer.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var name = token.Replace("~1", "/").Replace("~0", "~");
            if (current.ValueKind != JsonValueKind.Object || !current.TryGetProperty(name, out current))
                return default;
        }
        return current;
    }

    private static string EscapeToken(string name) => name.Replace("~", "~0").Replace("/", "~1");

    // A pointer in a URI fragment is percent-encoded, as path templates hold braces.
    private static string EscapeFragment(string pointer) =>
        string.Join('/', pointer.Split('/').Select(Uri.EscapeDataString));

    /// <summary>YAML to JSON with YAML 1.2's core types: a plain scalar can be a boolean, null or a
    /// number, and a quoted one is always a string, so <c>'200'</c> stays a key and
    /// <c>const: true</c> stays a boolean.</summary>
    private static JsonNode? ToJson(YamlNode node) => node switch
    {
        YamlMappingNode map => new JsonObject(map.Children.Select(c =>
            KeyValuePair.Create(((YamlScalarNode)c.Key).Value!, ToJson(c.Value)))),
        YamlSequenceNode list => new JsonArray(list.Children.Select(ToJson).ToArray()),
        YamlScalarNode scalar => ToJson(scalar),
        _ => throw new InvalidOperationException($"Unexpected YAML node {node.NodeType} at {node.Start}."),
    };

    private static JsonNode? ToJson(YamlScalarNode scalar)
    {
        var value = scalar.Value ?? string.Empty;
        if (scalar.Style != ScalarStyle.Plain)
            return JsonValue.Create(value);

        return value switch
        {
            "true" or "True" or "TRUE" => JsonValue.Create(true),
            "false" or "False" or "FALSE" => JsonValue.Create(false),
            "" or "~" or "null" or "Null" or "NULL" => null,
            _ when IntegerPattern().IsMatch(value) => JsonValue.Create(long.Parse(value, CultureInfo.InvariantCulture)),
            _ when FloatPattern().IsMatch(value) => JsonValue.Create(double.Parse(value, CultureInfo.InvariantCulture)),
            _ => JsonValue.Create(value),
        };
    }

    [GeneratedRegex(@"^[-+]?[0-9]+$")]
    private static partial Regex IntegerPattern();

    [GeneratedRegex(@"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")]
    private static partial Regex FloatPattern();
}
