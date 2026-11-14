using System.Buffers.Text;
using System.Text.Json;
using NSec.Cryptography;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>Checks a license key offline against the public keys this build trusts, with the same
/// token as Lpdf's: <c>&lt;payload&gt;.&lt;signature&gt;</c>, the payload JSON in Base64url, the
/// signature an Ed25519 signature over the payload's bytes, also in Base64url.</summary>
/// <remarks>
/// <para>
/// The claims: <c>product</c> (<c>authstack</c>), <c>tier</c>, <c>v</c> (the major version the key was
/// issued for), <c>exp</c> (Unix seconds) and <c>kid</c> (which signing key signed it). The portal
/// mints them. Expiry is gated on the claim being present, not on the tier: a dated key expires
/// whatever its tier, and only an Enterprise key may have no date, since it is locked to its major
/// version. A Community or Professional key with no <c>exp</c> is malformed rather than perpetual,
/// so a portal that dropped the claim cannot mint a key that never lapses.
/// </para>
/// <para>
/// The key's grace is in its <c>exp</c>: the portal signs the date the key stops working, the end of
/// the term plus the grace the license gives, so nothing here adds days to it.
/// </para>
/// </remarks>
internal static class LicenseKeyVerifier
{
    /// <summary>The product a key must name.</summary>
    public const string Product = "authstack";

    /// <summary>The major version of AuthStack's license. A key carries the major it was issued for,
    /// and a key for another major is refused. Like Lpdf's, it is the license's major, kept apart
    /// from the package's version: it moves when AuthStack's first major release or a later one asks
    /// customers for new keys, and the portal's product setting says the same number.</summary>
    public const int MajorVersion = 1;

    private const int Ed25519SignatureLength = 64;

    /// <summary>Checks <paramref name="token"/> against <paramref name="trusted"/>.</summary>
    /// <param name="token">The license key as the app was given it, or null or blank for none.</param>
    /// <param name="trusted">The public keys this build trusts.</param>
    /// <param name="now">The time the key's <c>exp</c> is compared with.</param>
    /// <returns>The key's status, with its claims once its signature verified. Never throws: a
    /// key that cannot be read is <see cref="LicenseKeyStatus.Malformed"/>.</returns>
    public static LicenseKeyReport Check(string? token, TrustedLicenseKeys trusted, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(trusted);

        if (string.IsNullOrWhiteSpace(token))
            return new LicenseKeyReport(LicenseKeyStatus.NoKey);

        if (!TrySplit(token.Trim(), out var payload, out var signature))
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);

        using var document = ParseObject(payload);
        if (document is null || signature.Length != Ed25519SignatureLength)
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);
        var claims = document.RootElement;

        // The kid selects the key to verify with, so it is read before anything else is trusted,
        // and a bad one is malformed whichever keys this build embeds, including none.
        if (!TryReadKeyId(claims, out var keyId))
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);
        if (!trusted.TryGet(keyId, out var publicKey))
            return new LicenseKeyReport(LicenseKeyStatus.UnknownKey);

        // Told apart from UnknownKey on purpose: a trusted key whose signature fails means the
        // payload was altered or signed over other bytes, a different investigation from "this is
        // not one of our keys".
        if (!SignatureAlgorithm.Ed25519.Verify(publicKey, payload, signature))
            return new LicenseKeyReport(LicenseKeyStatus.BadSignature);

        // From here on the claims are the portal's, and are reported even when the key is refused:
        // an expired or wrong-version key still says which tier it is.
        if (!TryReadString(claims, "product", out var product)
            || !TryReadString(claims, "tier", out var tier)
            || !TryReadInteger(claims, "v", out var major))
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);

        if (!TryReadExpiry(claims, out var expires))
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);

        // Before the version, which would otherwise explain another product's key as an AuthStack
        // key from the wrong era.
        if (product != Product)
            return new LicenseKeyReport(LicenseKeyStatus.WrongProduct, tier, expires);
        if (major != MajorVersion)
            return new LicenseKeyReport(LicenseKeyStatus.VersionMismatch, tier, expires);

        if (expires is null && !tier.Equals("enterprise", StringComparison.OrdinalIgnoreCase))
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);
        if (expires is { } date && now > date)
            return new LicenseKeyReport(LicenseKeyStatus.Expired, tier, expires);

        return new LicenseKeyReport(LicenseKeyStatus.Licensed, tier, expires);
    }

    private static bool TrySplit(string token, out byte[] payload, out byte[] signature)
    {
        payload = [];
        signature = [];

        var dot = token.IndexOf('.');
        if (dot <= 0 || dot == token.Length - 1)
            return false;

        try
        {
            payload = Base64Url.DecodeFromChars(token.AsSpan(0, dot));
            signature = Base64Url.DecodeFromChars(token.AsSpan(dot + 1));
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static JsonDocument? ParseObject(byte[] payload)
    {
        try
        {
            var document = JsonDocument.Parse(payload);
            if (document.RootElement.ValueKind == JsonValueKind.Object)
                return document;
            document.Dispose();
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool TryReadKeyId(JsonElement claims, out string keyId)
    {
        keyId = string.Empty;
        if (!TryReadString(claims, "kid", out var kid) || kid.Length != 16 || !TrustedLicenseKeys.TryParseHex(kid, out _))
            return false;

        keyId = kid.ToLowerInvariant();
        return true;
    }

    private static bool TryReadString(JsonElement claims, string name, out string value)
    {
        value = string.Empty;
        if (!claims.TryGetProperty(name, out var claim) || claim.ValueKind != JsonValueKind.String)
            return false;

        value = claim.GetString() ?? string.Empty;
        return true;
    }

    private static bool TryReadInteger(JsonElement claims, string name, out long value)
    {
        value = 0;
        return claims.TryGetProperty(name, out var claim)
            && claim.ValueKind == JsonValueKind.Number
            && claim.TryGetInt64(out value);
    }

    /// <summary>Reads <c>exp</c>: false when it is there but not a date; true with null when it is
    /// absent, which only a version-locked Enterprise key may be.</summary>
    private static bool TryReadExpiry(JsonElement claims, out DateTimeOffset? expires)
    {
        expires = null;
        if (!claims.TryGetProperty("exp", out _))
            return true;
        if (!TryReadInteger(claims, "exp", out var seconds)
            || seconds < DateTimeOffset.MinValue.ToUnixTimeSeconds()
            || seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            return false;

        expires = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }
}
