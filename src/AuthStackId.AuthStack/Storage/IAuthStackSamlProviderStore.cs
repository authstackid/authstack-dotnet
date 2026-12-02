namespace AuthStackId.AuthStack.Storage;

/// <summary>The SAML providers added in the admin area, a second source beside the SAML entries of the
/// settings: a B2B app adds a customer's IdP without a change of configuration or a redeploy.</summary>
/// <remarks>
/// <para>
/// Storage that comes with the admin area, as <see cref="IAuthStackAuditStore"/> does. The built-in store
/// calls register one: the in-memory and DynamoDB ones, the EF Core ones that keep users, and the Redis one
/// when no other store call registered one first, since the providers are kept for good. Without the admin
/// area nothing reads it, and the settings are the only source.
/// </para>
/// <para>
/// A sign-in reads its provider by id, one key lookup, so a change takes effect at the next sign-in on
/// every app instance. A change is made on the version it read and is refused when the stored version has
/// moved on meanwhile, so two instances never keep two setups under one version.
/// </para>
/// </remarks>
public interface IAuthStackSamlProviderStore
{
    /// <summary>The provider with this id, or null when there is none. Ids are lower case.</summary>
    Task<StoredSamlProvider?> GetAsync(string id, CancellationToken ct = default);

    /// <summary>Every provider, off ones included, in no particular order.</summary>
    Task<IReadOnlyList<StoredSamlProvider>> ListAsync(CancellationToken ct = default);

    /// <summary>Adds a provider at version 1.</summary>
    /// <returns>The provider as stored, or null when one with its id is already there.</returns>
    Task<StoredSamlProvider?> CreateAsync(StoredSamlProvider provider, CancellationToken ct = default);

    /// <summary>Replaces a provider with a changed copy, at the next version, only while the stored one is
    /// still at <see cref="StoredSamlProvider.Version"/> of <paramref name="changed"/>: the version the change
    /// was made on. Atomic: of two changes made on one version, one is kept.</summary>
    /// <returns>The provider as stored, or null when the stored one is at another version or gone.</returns>
    Task<StoredSamlProvider?> UpdateAsync(StoredSamlProvider changed, CancellationToken ct = default);

    /// <summary>Removes a provider.</summary>
    /// <returns>Whether there was one to remove.</returns>
    Task<bool> DeleteAsync(string id, CancellationToken ct = default);
}
