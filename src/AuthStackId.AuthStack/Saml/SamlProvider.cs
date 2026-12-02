using System.Security.Cryptography.X509Certificates;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens.Saml2;

namespace AuthStackId.AuthStack.Saml;

/// <summary>One SAML identity provider the app signs in with: its setup, from a SAML entry in the settings
/// or a provider added in the admin area, the IdP's metadata, fetched and kept, and the documents the app
/// sends it.</summary>
/// <remarks>
/// Not an <see cref="Providers.IAuthStackOAuthProvider"/>: SAML has no code exchange, and the IdP returns
/// the browser with a form post. The routes are <c>SamlEndpoints</c>, and every one of them finds a
/// provider through <see cref="SamlProviders"/>.
/// </remarks>
internal sealed class SamlProvider
{
    /// <summary>The largest IdP metadata document read. One IdP's metadata is a few kilobytes; a
    /// federation's, which lists thousands, is no setup for one entry.</summary>
    internal const int MaxMetadataBytes = 5 * 1024 * 1024;

    private readonly IHttpClientFactory _http;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly SamlIdp? _configuredIdp;
    private readonly SemaphoreSlim _fetch = new(1, 1);
    private readonly string _signatureAlgorithm = Saml2SecurityAlgorithms.RsaSha256Signature;
    // Swapped whole, as one reference, so a read without the lock never sees half of a refresh.
    private FetchedIdp? _fetched;

    /// <param name="id">The provider's id.</param>
    /// <param name="entry">Its setup. A stored provider's is made from its record (<see cref="SamlProviders"/>).</param>
    /// <param name="app">The app-wide SAML settings: the entity ID, and the signing certificate and key, for
    /// an entry that doesn't set them, which a stored provider never does.</param>
    /// <param name="stored">The record of a provider added in the admin area; null for one from the settings.</param>
    internal SamlProvider(
        string id, ProviderEntry entry, SamlOptions app, IHttpClientFactory http, TimeProvider time, ILogger logger,
        StoredSamlProvider? stored = null)
    {
        Id = id;
        Entry = entry;
        Stored = stored;
        _http = http;
        _time = time;
        _logger = logger;
        SpEntityId = (string.IsNullOrWhiteSpace(entry.SpEntityId) ? app.SpEntityId : entry.SpEntityId) ?? string.Empty;
        EmailDomains = SamlEmailDomains.Of(entry.EmailDomains);
        NameIdFormat = SamlNameIdFormats.FromSetting(entry.NameIdFormat);
        // The entry's own pair when it sets either half, which startup checks; else the app's.
        var (certificatePem, keyPem) = string.IsNullOrWhiteSpace(entry.SpCertificate) && string.IsNullOrWhiteSpace(entry.SpPrivateKey)
            ? (app.SpCertificate, app.SpPrivateKey)
            : (entry.SpCertificate, entry.SpPrivateKey);
        if (entry.SignRequests && SamlCertificates.TryReadSigningPair(certificatePem, keyPem, out var signing))
        {
            SigningCertificate = signing;
            using var ecdsa = signing.GetECDsaPublicKey();
            if (ecdsa is not null)
                _signatureAlgorithm = Saml2SecurityAlgorithms.EcdsaSha256Signature;
        }

        if (string.IsNullOrWhiteSpace(entry.MetadataUrl)
            && SamlCertificates.TryRead(entry.IdpCertificate, out var idpCertificate)
            && Uri.TryCreate(entry.SsoUrl, UriKind.Absolute, out var ssoUrl))
            _configuredIdp = new SamlIdp(entry.IdpEntityId ?? string.Empty, ssoUrl, [idpCertificate]);
    }

    /// <summary>The provider's id, its entry's key as configured.</summary>
    public string Id { get; }

    /// <summary>The entry's settings.</summary>
    public ProviderEntry Entry { get; }

    /// <summary>The record of a provider added in the admin area; null for a SAML entry of the settings.</summary>
    public StoredSamlProvider? Stored { get; }

    /// <summary>The name the admin area shows: a stored provider's own, else the id.</summary>
    public string Name => Stored?.Name ?? Id;

    /// <summary>The URI that names the app to the IdP: the AuthnRequest's issuer, and the audience an
    /// assertion must name.</summary>
    public string SpEntityId { get; }

    /// <summary>The address domains this IdP may sign in, normalized.</summary>
    public IReadOnlySet<string> EmailDomains { get; }

    /// <summary>The NameID format the AuthnRequest asks for, as a URI.</summary>
    public string NameIdFormat { get; }

    /// <summary>The app's certificate and key for signed requests, or null when requests are unsigned.</summary>
    public X509Certificate2? SigningCertificate { get; }

    /// <summary>The IdP's certificate from the settings, for an IdP set up without a metadata URL; null
    /// otherwise.</summary>
    public X509Certificate2? ConfiguredIdpCertificate => _configuredIdp?.SigningCertificates[0];

    /// <summary>The IdP as the app knows it: from the settings, or from its metadata, fetched at the
    /// first sign-in and again once <see cref="ProviderEntry.MetadataRefreshIntervalHours"/> have passed.</summary>
    /// <remarks>
    /// A fetch that fails keeps the copy fetched before, if there is one, so an IdP whose metadata URL
    /// is briefly down doesn't stop sign-ins. One fetch runs at a time.
    /// </remarks>
    /// <exception cref="SamlMetadataException">There is no copy, and the metadata couldn't be fetched or
    /// read.</exception>
    public async Task<SamlIdp> GetIdpAsync(CancellationToken cancellationToken = default)
    {
        if (_configuredIdp is not null)
            return _configuredIdp;

        if (Current() is { } current)
            return current;

        await _fetch.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Current() is { } fetchedMeanwhile)
                return fetchedMeanwhile;

            try
            {
                var idp = await FetchAsync(cancellationToken).ConfigureAwait(false);
                Volatile.Write(ref _fetched, new FetchedIdp(idp, _time.GetUtcNow()));
                return idp;
            }
            catch (Exception ex) when (ex is HttpRequestException or SamlMetadataException
                                           or System.Xml.XmlException or Saml2RequestException or ArgumentException
                                           or FormatException or System.Security.Cryptography.CryptographicException
                                       || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                _logger.LogError(
                    ex, "Could not fetch the metadata of SAML provider {Provider} from {MetadataUrl}",
                    Id, Entry.MetadataUrl);
                if (Volatile.Read(ref _fetched) is { } stale)
                    return stale.Idp;
                throw ex as SamlMetadataException
                      ?? new SamlMetadataException($"The metadata of SAML provider '{Id}' could not be fetched.", ex);
            }
        }
        finally
        {
            _fetch.Release();
        }
    }

    /// <summary>The URL that sends the browser to the IdP with an AuthnRequest, in the HTTP-Redirect
    /// binding: signed when the entry signs requests, with no RelayState.</summary>
    /// <param name="idp">The IdP, from <see cref="GetIdpAsync"/>.</param>
    /// <param name="requestId">The AuthnRequest's id, which the response names in <c>InResponseTo</c>.</param>
    /// <param name="callbackUrl">The site's callback, where the IdP is to post the response.</param>
    public string BuildSignInUrl(SamlIdp idp, string requestId, string callbackUrl)
    {
        var config = Configuration(idp.SsoUrl);
        var request = new Saml2AuthnRequest(config)
        {
            Id = new Saml2Id(requestId),
            AssertionConsumerServiceUrl = new Uri(callbackUrl),
            ProtocolBinding = ProtocolBindings.HttpPost,
            NameIdPolicy = new NameIdPolicy { AllowCreate = true, Format = NameIdFormat },
            ForceAuthn = Entry.ForceAuthn ? true : null,
        };
        var binding = new Saml2RedirectBinding();
        binding.Bind(request);
        return binding.RedirectLocation.OriginalString;
    }

    /// <summary>The SP metadata the IdP imports: the app's entity ID, one callback per site, the NameID
    /// format, whether requests are signed and the certificate they are signed with, and that assertions
    /// must be signed. Nothing in it is secret.</summary>
    /// <param name="callbackUrls">Each site's callback, the first being the default.</param>
    public string BuildSpMetadata(IReadOnlyList<string> callbackUrls)
    {
        var entity = new EntityDescriptor(Configuration(ssoUrl: null), signMetadata: false)
        {
            SPSsoDescriptor = new SPSsoDescriptor
            {
                AuthnRequestsSigned = SigningCertificate is not null,
                WantAssertionsSigned = true,
                SigningCertificates = SigningCertificate is null ? null : [SigningCertificate],
                NameIDFormats = [new Uri(NameIdFormat)],
                AssertionConsumerServices = callbackUrls
                    .Select((url, index) => new AssertionConsumerService
                    {
                        Binding = ProtocolBindings.HttpPost,
                        Location = new Uri(url),
                        Index = index,
                        IsDefault = index == 0,
                    })
                    .ToList(),
            },
        };
        return new Saml2Metadata(entity).CreateMetadata().ToXml();
    }

    private Saml2Configuration Configuration(Uri? ssoUrl)
    {
        var config = new Saml2Configuration { Issuer = SpEntityId, SingleSignOnDestination = ssoUrl };
        if (SigningCertificate is not null)
        {
            config.SignAuthnRequest = true;
            config.SigningCertificate = SigningCertificate;
            config.SignatureAlgorithm = _signatureAlgorithm;
        }
        return config;
    }

    private SamlIdp? Current() =>
        Volatile.Read(ref _fetched) is { } fetched
        && _time.GetUtcNow() - fetched.FetchedAt < TimeSpan.FromHours(Entry.MetadataRefreshIntervalHours)
            ? fetched.Idp
            : null;

    private async Task<SamlIdp> FetchAsync(CancellationToken cancellationToken)
    {
        // A provider of the settings has a client of its own, registered with its timeout. One added in the
        // admin area came after the clients were registered, so it shares one with no timeout, and the
        // timeout is the token's. Either way the fetch, the body included, ends at HttpTimeoutSeconds.
        var client = _http.CreateClient(Stored is null ? ProviderHttpClient.NameFor(Id) : ProviderHttpClient.StoredSaml);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Entry.HttpTimeoutSeconds));
        using var response = await client
            .GetAsync(Entry.MetadataUrl, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var xml = await ReadBoundedAsync(response.Content, timeout.Token).ConfigureAwait(false);

        var entity = new EntityDescriptor().ReadIdPSsoDescriptor(xml);
        var descriptor = entity.IdPSsoDescriptor
            ?? throw new SamlMetadataException($"The metadata of SAML provider '{Id}' has no IDPSSODescriptor.");
        var ssoUrl = descriptor.SingleSignOnServices?
            .FirstOrDefault(service => service.Binding == ProtocolBindings.HttpRedirect)?.Location
            ?? throw new SamlMetadataException(
                $"The metadata of SAML provider '{Id}' has no SingleSignOnService with the HTTP-Redirect binding.");
        var certificates = descriptor.SigningCertificates?.ToList() ?? [];
        if (certificates.Count == 0)
            throw new SamlMetadataException($"The metadata of SAML provider '{Id}' has no signing certificate.");
        if (string.IsNullOrWhiteSpace(entity.EntityId))
            throw new SamlMetadataException($"The metadata of SAML provider '{Id}' has no entityID.");

        return new SamlIdp(entity.EntityId, ssoUrl, certificates);
    }

    private static async Task<string> ReadBoundedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > MaxMetadataBytes)
            throw new SamlMetadataException($"The IdP's metadata is larger than {MaxMetadataBytes} bytes.");

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxMetadataBytes)
                throw new SamlMetadataException($"The IdP's metadata is larger than {MaxMetadataBytes} bytes.");
            buffer.Write(chunk, 0, read);
        }
        buffer.Position = 0;
        // UTF-8 unless a byte order mark says otherwise, which the reader also drops.
        using var reader = new StreamReader(buffer, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The IdP as its metadata described it, and when that was fetched.</summary>
    private sealed record FetchedIdp(SamlIdp Idp, DateTimeOffset FetchedAt);
}
