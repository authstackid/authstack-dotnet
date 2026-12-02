using System.Text.Json;

namespace AuthStackId.AuthStack.Storage;

/// <summary>How the Redis, DynamoDB and EF Core stores keep a <see cref="SamlAttempt"/>: one JSON value,
/// beside the id and whether it is answered, which the stores' conditions read.</summary>
internal static class SamlAttemptJson
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    internal static string Write(SamlAttempt attempt) => JsonSerializer.Serialize(attempt, Options);

    /// <summary>The attempt a stored value holds, or null for one that doesn't read, such as a value
    /// written by an older version: a record of attempts is no reason to fail a page.</summary>
    internal static SamlAttempt? Read(string? json)
    {
        if (string.IsNullOrEmpty(json))
            return null;
        try
        {
            return JsonSerializer.Deserialize<SamlAttempt>(json, Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
