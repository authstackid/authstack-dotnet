namespace AuthStackId.AuthStack.Configuration;

/// <summary>One site of an app that signs in on several, in <see cref="AuthStackOptions.Sites"/>: the
/// addresses a sign-in begun on it is built from.</summary>
public sealed class SiteEntry
{
    /// <summary>The site's address for AuthStack's routes, as the browser reaches them on it, such as
    /// <c>https://vault.example.com</c> when that site forwards <c>/authstack</c> to the backend. A
    /// request is matched to its site by this origin, and the OAuth callback URI is built from it.
    /// Required. An absolute http or https URL without a path, query or fragment; a trailing slash is
    /// trimmed.</summary>
    public string BackendUrl { get; set; } = string.Empty;

    /// <summary>The site's frontend, where a sign-in on it ends and its magic-link emails open.
    /// Defaults to <see cref="BackendUrl"/> when empty. An absolute http or https URL without a query
    /// or fragment; a trailing slash is trimmed.</summary>
    public string FrontendUrl { get; set; } = string.Empty;
}
