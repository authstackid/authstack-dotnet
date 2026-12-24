using System.Buffers.Text;
using System.Text.Json;
using NSec.Cryptography;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>Checks a license key offline against the public keys this build trusts, with the same
/// token as Lpdf's: <c>&lt;payload&gt;.&lt;signature&gt;</c>, the payload JSON in Base64url, the
/// signature an Ed25519 signature over the payload's bytes, also in Base64url.</summary>
/// <remarks>
/// <para>
/// The claims: <c>product</c> (<c>authstack</c>), <c>tier</c> and <c>kid</c> (which signing key signed
/// it), then how long the key works. A Community key carries <c>exp</c> (Unix seconds), which the clock
/// ends, and <c>v</c>, the major version it was issued for. A Professional or Enterprise key carries
/// <c>term</c> (Unix seconds), the end of the paid term it was issued in, and no <c>v</c>: a paid license
/// keeps every version released during its term, a new major version included, so the key works on every
/// build released by then, whatever the clock says (the <c>LICENSE</c>, sections 8.4 and 13.3). The
/// portal mints them.
/// </para>
/// <para>
/// Each check is gated on its claim being present, not on the tier: <c>v</c> is checked wherever it is
/// there, <c>exp</c> against the clock and <c>term</c> against this build's <see cref="ReleaseDate"/>.
/// The portal decides a key's kind when it mints it, and the claims record that decision, so neither side
/// keeps a list of tiers that has to stay in step. A key with neither date is malformed rather than
/// perpetual, so a portal that dropped the claim cannot mint a key that never lapses.
/// </para>
/// <para>
/// A Community key's grace is in its <c>exp</c>: the portal signs the date the key stops working, the end
/// of the term plus the grace the license gives, so nothing here adds days to it.
/// </para>
/// </remarks>
internal static class LicenseKeyVerifier
{
    /// <summary>The product a key must name.</summary>
    public const string Product = "authstack";

    /// <summary>The major version of AuthStack's license. A Community key carries the major it was issued
    /// for, and a key for another major is refused; a paid key carries none. Like Lpdf's, it is the license's major, kept apart
    /// from the package's version: it moves when AuthStack's first major release or a later one asks
    /// customers for new keys, and the portal's product setting says the same number.</summary>
    public const int MajorVersion = 1;

    private const int Ed25519SignatureLength = 64;

    /// <summary>Checks <paramref name="token"/> against <paramref name="trusted"/>.</summary>
    /// <param name="token">The license key as the app was given it, or null or blank for none.</param>
    /// <param name="trusted">The public keys this build trusts.</param>
    /// <param name="now">The time a Community key's <c>exp</c> is compared with.</param>
    /// <param name="released">This build's release date, which a paid key's <c>term</c> is compared with.</param>
    /// <returns>The key's status, with its claims once its signature verified. Never throws: a
    /// key that cannot be read is <see cref="LicenseKeyStatus.Malformed"/>.</returns>
    public static LicenseKeyReport Check(string? token, TrustedLicenseKeys trusted, DateTimeOffset now, ReleaseDate released)
    {
        ArgumentNullException.ThrowIfNull(trusted);
        ArgumentNullException.ThrowIfNull(released);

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
            || !TryReadOptionalInteger(claims, "v", out var major)
            || !TryReadOptionalDate(claims, "exp", out var expires)
            || !TryReadOptionalDate(claims, "term", out var covers))
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);

        // Before the version, which would otherwise explain another product's key as an AuthStack
        // key from the wrong era.
        if (product != Product)
            return new LicenseKeyReport(LicenseKeyStatus.WrongProduct, tier, expires, covers);
        if (major is { } issuedFor && issuedFor != MajorVersion)
            return new LicenseKeyReport(LicenseKeyStatus.VersionMismatch, tier, expires, covers);

        if (expires is null && covers is null)
            return new LicenseKeyReport(LicenseKeyStatus.Malformed);
        if (expires is { } date && now > date)
            return new LicenseKeyReport(LicenseKeyStatus.Expired, tier, expires, covers);
        // The start of the release day: a term that ends any time on that day covers the build.
        if (covers is { } termEnd && released.Start > termEnd)
            return new LicenseKeyReport(LicenseKeyStatus.ReleasedAfterTerm, tier, expires, covers, released);

        return new LicenseKeyReport(LicenseKeyStatus.Licensed, tier, expires, covers);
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

    /// <summary>Reads a claim that may be absent: false when it is there but not a whole number; true with
    /// null when it is absent.</summary>
    private static bool TryReadOptionalInteger(JsonElement claims, string name, out long? value)
    {
        value = null;
        if (!claims.TryGetProperty(name, out _))
            return true;
        if (!TryReadInteger(claims, name, out var number))
            return false;

        value = number;
        return true;
    }

    /// <summary>Reads a date claim in Unix seconds, <c>exp</c> or <c>term</c>: false when it is there but
    /// not a date; true with null when it is absent.</summary>
    private static bool TryReadOptionalDate(JsonElement claims, string name, out DateTimeOffset? date)
    {
        date = null;
        if (!TryReadOptionalInteger(claims, name, out var seconds))
            return false;
        if (seconds is not { } unix)
            return true;
        if (unix < DateTimeOffset.MinValue.ToUnixTimeSeconds() || unix > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            return false;

        date = DateTimeOffset.FromUnixTimeSeconds(unix);
        return true;
    }
}
