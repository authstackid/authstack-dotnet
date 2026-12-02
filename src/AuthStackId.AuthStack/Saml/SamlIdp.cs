using System.Security.Cryptography.X509Certificates;

namespace AuthStackId.AuthStack.Saml;

/// <summary>What the app knows of a SAML identity provider: from its metadata, or from the three
/// settings of an IdP without a metadata URL.</summary>
/// <param name="EntityId">The IdP's entity ID, the issuer its responses and assertions must carry.</param>
/// <param name="SsoUrl">Where the AuthnRequest is sent, with the HTTP-Redirect binding.</param>
/// <param name="SigningCertificates">The certificates a response may be signed with. More than one while
/// the IdP rolls its certificate over.</param>
internal sealed record SamlIdp(string EntityId, Uri SsoUrl, IReadOnlyList<X509Certificate2> SigningCertificates);
