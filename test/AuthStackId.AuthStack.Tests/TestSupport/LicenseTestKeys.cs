using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Licensing;
using NSec.Cryptography;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A signing key made for a test, and the license keys it signs in the portal's format:
/// <c>&lt;payload&gt;.&lt;signature&gt;</c>, the claims as JSON in Base64url, and an Ed25519
/// signature over the payload's bytes. No real signing key is involved, so a key minted here is
/// trusted only by a test that hands <see cref="Trusted"/> to the app.</summary>
internal sealed class LicenseTestKeys : IDisposable
{
    private readonly Key _key = Key.Create(
        SignatureAlgorithm.Ed25519,
        new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });

    /// <summary>The raw public key.</summary>
    public byte[] PublicKey => _key.PublicKey.Export(KeyBlobFormat.RawPublicKey);

    /// <summary>The public key in hex, as a package build is given it.</summary>
    public string PublicKeyHex => Convert.ToHexStringLower(PublicKey);

    /// <summary>The <c>kid</c> a key signed with this one carries.</summary>
    public string KeyId => TrustedLicenseKeys.KeyId(PublicKey);

    /// <summary>A build that trusts this key and no other.</summary>
    public TrustedLicenseKeys Trusted => new([PublicKey]);

    /// <summary>Mints a license key as the portal would.</summary>
    /// <param name="tier"><c>community</c>, <c>professional</c> or <c>enterprise</c>.</param>
    /// <param name="expires">The date it stops working, grace included; null for a version-locked key.</param>
    /// <param name="version">The major version it is issued for.</param>
    /// <param name="product">The product it is issued for.</param>
    /// <returns>The license key.</returns>
    public string Mint(
        string tier = "community",
        DateTimeOffset? expires = null,
        int version = LicenseKeyVerifier.MajorVersion,
        string product = LicenseKeyVerifier.Product)
    {
        var claims = new Dictionary<string, object>
        {
            ["product"] = product,
            ["fmt"] = 1,
            ["tier"] = tier,
            ["v"] = version,
        };
        if (expires is { } date)
            claims["exp"] = date.ToUnixTimeSeconds();
        claims["kid"] = KeyId;
        claims["lno"] = "L-7K3M9Q";
        claims["kno"] = 1;
        return Mint(claims);
    }

    /// <summary>Signs exactly these claims, for a test that needs one the portal would not write.</summary>
    /// <param name="claims">The claims, in the order they are written.</param>
    /// <returns>The license key.</returns>
    public string Mint(IReadOnlyDictionary<string, object> claims) =>
        Sign(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(claims)));

    /// <summary>Signs a payload, whatever it holds.</summary>
    /// <param name="payload">The bytes the signature covers.</param>
    /// <returns>The payload and its signature joined as a license key.</returns>
    public string Sign(byte[] payload) =>
        $"{Base64Url.EncodeToString(payload)}.{Base64Url.EncodeToString(SignatureAlgorithm.Ed25519.Sign(_key, payload))}";

    /// <summary>The signature this key makes over a payload, for a test that joins the two itself.</summary>
    /// <param name="payload">The bytes the signature covers.</param>
    /// <returns>The raw signature.</returns>
    public byte[] SignatureOf(byte[] payload) => SignatureAlgorithm.Ed25519.Sign(_key, payload);

    public void Dispose() => _key.Dispose();
}
