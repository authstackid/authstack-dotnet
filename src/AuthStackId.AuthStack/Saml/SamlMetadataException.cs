namespace AuthStackId.AuthStack.Saml;

/// <summary>A SAML IdP's metadata could not be fetched or read, and no earlier copy is kept.</summary>
internal sealed class SamlMetadataException(string message, Exception? inner = null) : Exception(message, inner);
