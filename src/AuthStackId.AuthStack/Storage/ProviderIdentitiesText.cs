using System.Text.Json;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>
/// Converts <c>AuthStackUser.Identities</c> to and from the JSON text that column-oriented stores
/// persist.
/// </summary>
/// <remarks>
/// JSON rather than a native map type because it is the one shape every backend supports
/// identically. Nothing queries by these values — they are evidence read alongside the user record
/// that was already being loaded — so there is no index to give up.
/// </remarks>
internal static class ProviderIdentitiesText
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    /// <summary>Null for an empty map, so a user who has never signed in through a provider does
    /// not carry an empty-object column.</summary>
    internal static string? ToText(Dictionary<string, ProviderIdentity> identities) =>
        identities.Count == 0 ? null : JsonSerializer.Serialize(identities, Options);

    /// <summary>Absent text reads back as an empty map — a row written before this field existed is
    /// missing it, not corrupt. Malformed text is left to throw: we wrote it, so unreadable text
    /// means something is wrong that silently discarding the evidence would hide.</summary>
    internal static Dictionary<string, ProviderIdentity> FromText(string? text) =>
        string.IsNullOrEmpty(text)
            ? []
            : JsonSerializer.Deserialize<Dictionary<string, ProviderIdentity>>(text, Options) ?? [];
}
