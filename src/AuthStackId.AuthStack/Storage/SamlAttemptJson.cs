using System.Text.Json;

namespace AuthStackId.AuthStack.Storage;

/// <summary>How the Redis, DynamoDB and EF Core stores keep a <see cref="SamlAttempt"/>: one JSON value,
/// beside the id and whether it is answered, which the stores' conditions read.</summary>
internal static class SamlAttemptJson
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    internal static string Write(SamlAttempt attempt) => JsonSerializer.Serialize(attempt, Options);

    /// <summary>The attempt a stored value holds, or null for an empty slot.</summary>
    internal static SamlAttempt? Read(string? json) =>
        string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<SamlAttempt>(json, Options);
}
