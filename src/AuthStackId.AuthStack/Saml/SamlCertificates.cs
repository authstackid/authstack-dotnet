using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthStackId.AuthStack.Saml;

/// <summary>Reads the certificates a SAML entry names in its settings: the IdP's signing certificate,
/// and the app's own certificate and key for signed requests.</summary>
internal static class SamlCertificates
{
    private const string PemCertificateHeader = "-----BEGIN CERTIFICATE-----";

    /// <summary>Reads a certificate written as PEM, or as the base64 of its DER bytes, which is how IdPs
    /// show one for copying.</summary>
    /// <param name="text">The setting's value.</param>
    /// <param name="certificate">The certificate, when it reads.</param>
    /// <returns>Whether the text is one certificate.</returns>
    internal static bool TryRead(string? text, [NotNullWhen(true)] out X509Certificate2? certificate)
    {
        certificate = null;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        try
        {
            if (text.Contains(PemCertificateHeader, StringComparison.Ordinal))
            {
                certificate = X509Certificate2.CreateFromPem(text);
                return true;
            }

            // Base64 with the whitespace an IdP's page or a settings file adds dropped.
            var base64 = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
            certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(base64));
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>Reads the app's signing certificate and its private key, both PEM, as one certificate
    /// that can sign.</summary>
    /// <param name="certificatePem">The certificate.</param>
    /// <param name="privateKeyPem">Its private key, PKCS#8 or PKCS#1.</param>
    /// <param name="certificate">The certificate with its key, when both read and belong together.</param>
    /// <returns>Whether the two make a certificate that can sign.</returns>
    internal static bool TryReadSigningPair(
        string? certificatePem, string? privateKeyPem, [NotNullWhen(true)] out X509Certificate2? certificate)
    {
        certificate = null;
        if (string.IsNullOrWhiteSpace(certificatePem) || string.IsNullOrWhiteSpace(privateKeyPem))
            return false;
        try
        {
            using var withEphemeralKey = X509Certificate2.CreateFromPem(certificatePem, privateKeyPem);
            // A key read from PEM is ephemeral, which the XML signer can't use on every platform; a round
            // trip through PKCS#12 gives a certificate whose key it can. Kept out of any key store where the
            // platform allows it: macOS has no ephemeral key set.
            var flags = OperatingSystem.IsMacOS()
                ? X509KeyStorageFlags.Exportable
                : X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet;
            certificate = X509CertificateLoader.LoadPkcs12(
                withEphemeralKey.Export(X509ContentType.Pkcs12), password: null, flags);
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }
}
