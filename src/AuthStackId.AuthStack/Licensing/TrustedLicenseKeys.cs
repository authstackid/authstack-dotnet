using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Security.Cryptography;
using NSec.Cryptography;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>The public keys this build trusts to sign a license key, each found by its <c>kid</c>.</summary>
/// <remarks>
/// The keys are compiled in, never read from configuration: a setting that could add a trusted key
/// would let anyone sign their own license. A package build passes them as the MSBuild property
/// <c>AuthStackLicensePublicKeys</c>, comma-separated 32-byte public keys in hex, which the project
/// writes into the assembly's metadata. Several keys on the command line need each comma written as
/// <c>%2C</c>, or the property set in the environment. A build given none trusts nothing, so every key it is
/// handed is <see cref="LicenseKeyStatus.UnknownKey"/>. Keeping several makes a signing key's
/// rotation possible: the new key is added to the build, keys signed with the old one keep
/// working, and the old one is dropped after the keys it signed have run out.
/// </remarks>
internal sealed class TrustedLicenseKeys
{
    /// <summary>The assembly metadata key the project stores the public keys under.</summary>
    public const string AssemblyMetadataKey = "AuthStack.LicensePublicKeys";

    private readonly Dictionary<string, PublicKey> _byKeyId = [];

    /// <summary>Trusts <paramref name="publicKeys"/>; an entry that is not a 32-byte Ed25519 public
    /// key is left out, as an unusable key trusts nothing.</summary>
    /// <param name="publicKeys">Raw public keys.</param>
    public TrustedLicenseKeys(IEnumerable<byte[]> publicKeys)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);

        foreach (var bytes in publicKeys)
        {
            if (PublicKey.TryImport(SignatureAlgorithm.Ed25519, bytes, KeyBlobFormat.RawPublicKey, out var key) && key is not null)
                _byKeyId[KeyId(bytes)] = key;
        }
    }

    /// <summary>The keys written into this assembly at build time, none when the build was given none.</summary>
    /// <returns>The trusted keys of this build.</returns>
    public static TrustedLicenseKeys FromAssembly()
    {
        var listed = typeof(TrustedLicenseKeys).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(attribute => attribute.Key == AssemblyMetadataKey)?.Value;
        return FromHex(listed);
    }

    /// <summary>Reads comma-separated public keys in hex, as a package build is given them.</summary>
    /// <param name="commaSeparated">The keys, or null or empty for none.</param>
    /// <returns>The trusted keys; an entry that is not hex is left out.</returns>
    public static TrustedLicenseKeys FromHex(string? commaSeparated) =>
        new((commaSeparated ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(entry => TryParseHex(entry, out var bytes) ? bytes : [])
            .Where(bytes => bytes.Length > 0));

    /// <summary>Reads a string of hex digit pairs.</summary>
    /// <param name="hex">The text, either case.</param>
    /// <param name="bytes">The bytes, when <paramref name="hex"/> is whole hex.</param>
    /// <returns>Whether <paramref name="hex"/> is an even number of hex digits.</returns>
    public static bool TryParseHex(string hex, [NotNullWhen(true)] out byte[]? bytes)
    {
        try
        {
            bytes = Convert.FromHexString(hex);
            return true;
        }
        catch (FormatException)
        {
            bytes = null;
            return false;
        }
    }

    /// <summary>A signing key's fingerprint, as a license key's <c>kid</c> claim carries it: the
    /// first 8 bytes of the SHA-256 of the public key, in lowercase hex.</summary>
    /// <param name="publicKey">The raw public key.</param>
    /// <returns>Sixteen lowercase hex characters.</returns>
    public static string KeyId(byte[] publicKey) =>
        Convert.ToHexStringLower(SHA256.HashData(publicKey)[..8]);

    /// <summary>Finds the trusted key a license key names.</summary>
    /// <param name="keyId">The <c>kid</c> claim, 16 lowercase hex characters.</param>
    /// <param name="key">The public key, when trusted.</param>
    /// <returns>Whether this build trusts a key with that fingerprint.</returns>
    public bool TryGet(string keyId, [NotNullWhen(true)] out PublicKey? key) =>
        _byKeyId.TryGetValue(keyId, out key);
}
