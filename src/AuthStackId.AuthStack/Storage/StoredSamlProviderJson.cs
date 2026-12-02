using System.Text.Json;

namespace AuthStackId.AuthStack.Storage;

/// <summary>How the Redis, DynamoDB and EF Core stores keep a <see cref="StoredSamlProvider"/>: one JSON
/// value, beside its id and version, which the stores' conditions read.</summary>
internal static class StoredSamlProviderJson
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    internal static string Write(StoredSamlProvider provider) => JsonSerializer.Serialize(provider, Options);

    /// <summary>The provider a stored value holds, or null for none.</summary>
    internal static StoredSamlProvider? Read(string? json) =>
        string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<StoredSamlProvider>(json, Options);
}
