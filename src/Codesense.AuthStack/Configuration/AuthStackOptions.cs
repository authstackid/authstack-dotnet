using Codesense.AuthStack.Providers.Microsoft;

namespace Codesense.AuthStack.Configuration;

public class AuthStackOptions
{
    public const string SectionName = "AuthStack";

    public string JwtSecret { get; set; } = string.Empty;
    public string JwtIssuer { get; set; } = string.Empty;
    public string JwtAudience { get; set; } = string.Empty;
    public int AccessTokenMinutes { get; set; } = 15;
    public int RefreshTokenDays { get; set; } = 30;

    /// <summary>Which OAuth flows to enable. Defaults to Web only.</summary>
    public AuthFlows Flows { get; set; } = AuthFlows.Web;

    /// <summary>Base URL used to build the OAuth callback URI (e.g. "https://api.example.com").
    /// Leave empty to derive from the incoming request.</summary>
    public string CallbackBaseUrl { get; set; } = string.Empty;

    /// <summary>Base URL of the frontend SPA to redirect to after OAuth sign-in
    /// (e.g. "http://localhost:5173"). Defaults to CallbackBaseUrl when empty.</summary>
    public string FrontendUrl { get; set; } = string.Empty;

    /// <summary>When true, the OAuth callback redirect uses a hash-based URL
    /// (e.g. /#/auth/callback?nonce=...) for hash-routed SPAs.
    /// When false (default), uses a path-based URL (/auth/callback?nonce=...) for History API SPAs.</summary>
    public bool UseHashCallback { get; set; } = false;

    /// <summary>Name of the HttpOnly cookie used to carry the refresh token.</summary>
    public string RefreshCookieName { get; set; } = "auth_rt";

    /// <summary>When true, the access token is issued as an HttpOnly cookie instead of being returned
    /// in the response body. The frontend receives { accessTokenInCookie: true } instead of the token string.</summary>
    public bool UseAccessTokenCookie { get; set; } = false;

    /// <summary>Name of the HttpOnly cookie used to carry the access token when UseAccessTokenCookie is true.</summary>
    public string AccessTokenCookieName { get; set; } = "auth_at";

    /// <summary>Name of the HttpOnly cookie that carries the per-login CSRF binding token.
    /// Its SHA-256 hash is embedded in the signed state JWT so /callback can verify the two match.</summary>
    public string StateCsrfCookieName { get; set; } = "auth_state_csrf";

    public ProviderOptions Google { get; set; } = new();
    public MicrosoftProviderOptions Microsoft { get; set; } = new();
    public ProviderOptions GitHub { get; set; } = new();
}
