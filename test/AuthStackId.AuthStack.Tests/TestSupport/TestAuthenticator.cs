using System.Diagnostics;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fido2NetLib.Objects;
using Base64Url = System.Buffers.Text.Base64Url;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A software WebAuthn authenticator: answers create() and get() options the way a browser
/// and a platform authenticator would, with a real P-256 or RSA key, so the backend's verification
/// runs against genuine signatures rather than a mock.</summary>
public sealed class TestAuthenticator : IDisposable
{
    private const byte UserPresent = 0x01;
    private const byte UserVerified = 0x04;
    private const byte AttestedCredentialData = 0x40;

    private readonly AsymmetricAlgorithm _key;

    /// <summary>Makes an authenticator with a new key: ES256, the P-256 key Apple's and Google's
    /// passkeys have, or RS256, the RSA 2048 key Windows Hello's TPM often makes.</summary>
    public TestAuthenticator(COSE.Algorithm algorithm = COSE.Algorithm.ES256)
    {
        _key = algorithm switch
        {
            COSE.Algorithm.ES256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            COSE.Algorithm.RS256 => RSA.Create(2048),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Only ES256 and RS256 keys are made."),
        };
    }

    /// <summary>The credential's ID. Set to another authenticator's, it signs for that passkey with a
    /// key that isn't the one registered.</summary>
    public byte[] CredentialId { get; init; } = RandomNumberGenerator.GetBytes(16);

    /// <summary>The counter sent with the next response. 0 throughout is what a synced passkey does.</summary>
    public uint SignCount { get; set; }

    /// <summary>The page origin the browser would report in clientDataJSON.</summary>
    public string Origin { get; set; } = "http://localhost:5173";

    public string RpId { get; init; } = "localhost";

    /// <summary>The user handle stored at registration, sent back with every assertion.</summary>
    public byte[]? UserHandle { get; set; }

    /// <summary>The clientExtensionResults sent with each response. authstack-ui keeps PRF's
    /// <c>enabled</c> and strips its <c>results</c>, so that is what the backend sees.</summary>
    public object ClientExtensionResults { get; set; } = new { };

    /// <summary>Answers register/begin's options with the body register/complete expects.</summary>
    public object Create(JsonElement options)
    {
        UserHandle = Base64Url.DecodeFromChars(options.GetProperty("user").GetProperty("id").GetString());
        var clientData = ClientData("webauthn.create", options.GetProperty("challenge").GetString()!);

        var attestation = new CborWriter();
        attestation.WriteStartMap(3);
        attestation.WriteTextString("fmt");
        attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt");
        attestation.WriteStartMap(0);
        attestation.WriteEndMap();
        attestation.WriteTextString("authData");
        attestation.WriteByteString(AuthenticatorData(UserPresent | UserVerified | AttestedCredentialData, attested: true));
        attestation.WriteEndMap();

        return new
        {
            id = Base64Url.EncodeToString(CredentialId),
            rawId = Base64Url.EncodeToString(CredentialId),
            type = "public-key",
            response = new
            {
                attestationObject = Base64Url.EncodeToString(attestation.Encode()),
                clientDataJSON = Base64Url.EncodeToString(clientData),
                transports = new[] { "internal" },
            },
            clientExtensionResults = ClientExtensionResults,
        };
    }

    /// <summary>Answers login/begin's options with the body login/complete expects.</summary>
    public object Get(JsonElement options)
    {
        var clientData = ClientData("webauthn.get", options.GetProperty("challenge").GetString()!);
        var authenticatorData = AuthenticatorData(UserPresent | UserVerified, attested: false);
        var signature = Sign([.. authenticatorData, .. SHA256.HashData(clientData)]);

        return new
        {
            id = Base64Url.EncodeToString(CredentialId),
            rawId = Base64Url.EncodeToString(CredentialId),
            type = "public-key",
            response = new
            {
                authenticatorData = Base64Url.EncodeToString(authenticatorData),
                clientDataJSON = Base64Url.EncodeToString(clientData),
                signature = Base64Url.EncodeToString(signature),
                userHandle = UserHandle is null ? null : Base64Url.EncodeToString(UserHandle),
            },
            clientExtensionResults = ClientExtensionResults,
        };
    }

    public void Dispose() => _key.Dispose();

    private byte[] ClientData(string type, string challenge) =>
        JsonSerializer.SerializeToUtf8Bytes(new { type, challenge, origin = Origin, crossOrigin = false });

    // rpIdHash (32) | flags (1) | signCount (4, big-endian) | [aaguid (16) | idLength (2) | id | COSE key]
    private byte[] AuthenticatorData(int flags, bool attested)
    {
        var data = new List<byte>();
        data.AddRange(SHA256.HashData(Encoding.UTF8.GetBytes(RpId)));
        data.Add((byte)flags);
        data.AddRange([(byte)(SignCount >> 24), (byte)(SignCount >> 16), (byte)(SignCount >> 8), (byte)SignCount]);

        if (attested)
        {
            data.AddRange(new byte[16]); // all-zero AAGUID, as attestation "none" usually gives
            data.AddRange([(byte)(CredentialId.Length >> 8), (byte)CredentialId.Length]);
            data.AddRange(CredentialId);
            data.AddRange(CosePublicKey());
        }
        return [.. data];
    }

    private byte[] Sign(byte[] data) => _key switch
    {
        ECDsa ec => ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence),
        RSA rsa => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        _ => throw new UnreachableException("The constructor makes only ECDsa and RSA keys."),
    };

    private byte[] CosePublicKey() => _key switch
    {
        ECDsa ec => Ec2CoseKey(ec),
        RSA rsa => RsaCoseKey(rsa),
        _ => throw new UnreachableException("The constructor makes only ECDsa and RSA keys."),
    };

    private static byte[] Ec2CoseKey(ECDsa key)
    {
        var point = key.ExportParameters(includePrivateParameters: false).Q;
        var cose = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(5);
        cose.WriteInt32(1);  // kty
        cose.WriteInt32(2);  //   EC2
        cose.WriteInt32(3);  // alg
        cose.WriteInt32(-7); //   ES256
        cose.WriteInt32(-1); // crv
        cose.WriteInt32(1);  //   P-256
        cose.WriteInt32(-2); // x
        cose.WriteByteString(point.X!);
        cose.WriteInt32(-3); // y
        cose.WriteByteString(point.Y!);
        cose.WriteEndMap();
        return cose.Encode();
    }

    // RFC 8230: an RSA key in COSE is its modulus and public exponent, big-endian and unsigned, as
    // ExportParameters gives them.
    private static byte[] RsaCoseKey(RSA key)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);
        var cose = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(4);
        cose.WriteInt32(1);    // kty
        cose.WriteInt32(3);    //   RSA
        cose.WriteInt32(3);    // alg
        cose.WriteInt32(-257); //   RS256
        cose.WriteInt32(-1);   // n
        cose.WriteByteString(parameters.Modulus!);
        cose.WriteInt32(-2);   // e
        cose.WriteByteString(parameters.Exponent!);
        cose.WriteEndMap();
        return cose.Encode();
    }
}
