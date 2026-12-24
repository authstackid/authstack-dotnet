namespace AuthStackId.AuthStack.Configuration;

public class AuthStackOptions
{
    public const string SectionName = "AuthStack";

    /// <summary>The longest <see cref="RotationGraceSeconds"/> allowed. The in-memory and DynamoDB stores
    /// keep a rotation's marker for 5 minutes, and the Redis and EF Core stores for
    /// <c>RotationTombstoneTtl</c>, 60 seconds unless set, which startup checks against the grace.</summary>
    public const int MaxRotationGraceSeconds = 60;

    private Dictionary<string, ProviderEntry> _providers = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The license key from the portal, checked offline once at startup. With a valid key the
    /// <c>X-AuthStack</c> header says <c>ok</c> and the sign-in components drop their "Powered by
    /// AuthStack" notice; without one it says <c>unregistered</c>, and <c>expired</c> for a Community key
    /// past its date. A paid key works on every version released by the end of its term, and says
    /// <c>unregistered</c> on a later one. A missing, invalid or expired key logs a warning and never stops
    /// the app or a sign-in. Blank by default.</summary>
    public string LicenseKey { get; set; } = string.Empty;

    public string JwtSecret   { get; set; } = string.Empty;
    public string JwtIssuer   { get; set; } = string.Empty;
    public string JwtAudience { get; set; } = string.Empty;
    public int AccessTokenMinutes { get; set; } = 15;

    /// <summary>How long a session stays valid after the last activity (minutes).
    /// Resets on every /refresh call — the idle clock only starts ticking when the user stops using the app.</summary>
    public int SessionIdleMinutes { get; set; } = 43200; // 30 days

    /// <summary>Hard cap on total session lifetime from original sign-in (minutes). Null means no absolute cap.
    /// When set, the user is signed out after this many minutes regardless of activity.</summary>
    public int? SessionAbsoluteMinutes { get; set; } = null;

    /// <summary>How long after rotation a replayed old refresh cookie is still forwarded to the session
    /// that replaced it, instead of being treated as a stolen cookie. Covers two concurrent /refresh calls
    /// racing on the same cookie (two tabs, or an app tab and a library dashboard tab). Past this window,
    /// or past the 5-hop chain-following cap, a replay is treated as theft (RFC 6819 §5.2.2.3) and
    /// cascade-revokes the user's sessions, as it always has. At most <see cref="MaxRotationGraceSeconds"/>:
    /// the store keeps the marker a rotation leaves for a time of its own, and the grace is forwarded
    /// only while that marker is there.</summary>
    public int RotationGraceSeconds { get; set; } = 10;

    /// <summary>Which OAuth flows to enable. Defaults to Web only.</summary>
    public AuthFlows Flows { get; set; } = AuthFlows.Web;

    /// <summary>The redirect URIs of the browser extensions allowed to sign in through the extension
    /// flow, each exactly as the extension sends it, such as Chrome's
    /// <c>https://&lt;extension-id&gt;.chromiumapp.org/</c>. Required when <see cref="Flows"/>
    /// includes <see cref="AuthFlows.Extension"/>.</summary>
    /// <remarks>
    /// The sign-in result is sent only to one of these, so a sign-in that someone else started in the
    /// person's browser never reaches whoever started it. Compared exactly, as OAuth compares redirect
    /// URIs: a prefix or a pattern would let a URI the list never named through.
    /// </remarks>
    public List<string> ExtensionRedirectUris { get; set; } = [];

    /// <summary>The sites of an app that signs in on several with one backend, such as
    /// <c>https://example.com</c> and <c>https://vault.example.com</c>, each forwarding AuthStack's
    /// routes to it. Leave empty for an app on one site, which sets <see cref="FrontendUrl"/> and
    /// <see cref="BackendUrl"/> instead; startup refuses both at once.</summary>
    /// <remarks>
    /// Each request is matched to the site whose <see cref="SiteEntry.BackendUrl"/> is the address the
    /// browser used, its scheme and host, and the magic link, the return after a provider, the check of
    /// a hook's redirect and the provider's callback URI are built from that site. A request on an
    /// address no site names gets no link, no redirect and no provider start. Configuration still
    /// decides every address a token can go to: a forged Host header can at most pick another of the
    /// app's own sites. Behind a proxy that sends the backend another host, the app sets up ASP.NET
    /// Core's forwarded headers, so the request carries the browser's host from
    /// <c>X-Forwarded-Host</c> and <c>X-Forwarded-Proto</c>.
    /// </remarks>
    public List<SiteEntry> Sites { get; set; } = [];

    /// <summary>Base URL of this backend (e.g. "https://api.example.com"), used to build the OAuth
    /// callback URI and, when FrontendUrl is empty, the post-auth redirect target and the link in a
    /// magic-link email. Left empty with <see cref="Sites"/>, where each site has its own. Required
    /// when an OAuth provider is enabled and Sites isn't set: that URI is never built from
    /// the request's Host header. The backend's origin: an absolute http or https URL without a
    /// path, query or fragment; a trailing slash is trimmed. To serve the routes under a path, put
    /// it in the prefix passed to MapOAuthRoutes, such as "api/authstack".</summary>
    public string BackendUrl { get; set; } = string.Empty;

    /// <summary>Base URL of the frontend SPA that sign-in ends on and a magic-link email opens
    /// (e.g. "http://localhost:5173"). Defaults to BackendUrl when empty. Left empty with
    /// <see cref="Sites"/>, where each site has its own. An absolute http or https
    /// URL without a query or fragment; a trailing slash is trimmed here, but not in an app's own
    /// CORS policy, which takes the setting as written.</summary>
    public string FrontendUrl { get; set; } = string.Empty;

    /// <summary>When true, the redirects to <see cref="FrontendCallbackPath"/>, after an OAuth or
    /// magic-link email, put it after <c>/#</c> (e.g. <c>/#/auth/callback?nonce=...</c>) for
    /// hash-routed SPAs. When false (default), they use the path itself, with the nonce or token in
    /// the URL fragment (<c>/auth/callback#nonce=...</c>) for History API SPAs: a secret never goes in
    /// a query string.</summary>
    public bool UseHashCallback { get; set; } = false;

    /// <summary>The frontend route a sign-in ends on, where <c>&lt;authstack-callback&gt;</c> sits:
    /// the browser is sent there with a <c>nonce</c> in the fragment after a sign-in, or
    /// <c>?error=</c> after a failed one, and a magic link opens it with a <c>token</c> in the fragment. <c>/auth/callback</c> by default. A path starting with <c>/</c>, without a query
    /// or fragment; with <see cref="UseHashCallback"/> it goes after <c>/#</c>.</summary>
    public string FrontendCallbackPath { get; set; } = "/auth/callback";

    /// <summary>Name of the HttpOnly cookie used to carry the refresh token.</summary>
    public string RefreshCookieName { get; set; } = "auth_rt";

    /// <summary>When true, the access token is issued as an HttpOnly cookie instead of being returned
    /// in the response body. The frontend receives { accessTokenInCookie: true } instead of the token string.</summary>
    public bool UseAccessTokenCookie { get; set; } = false;

    /// <summary>Name of the HttpOnly cookie used to carry the access token when UseAccessTokenCookie is true.</summary>
    public string AccessTokenCookieName { get; set; } = "auth_at";

    /// <summary>The start of the name of the HttpOnly cookie that carries the per-login CSRF binding token.
    /// Each sign-in has a cookie of its own, named with this, an underscore and a hash of the id of its
    /// state token, so sign-ins started in two tabs of one browser do not overwrite each other. The
    /// token's SHA-256 hash is embedded in the signed state JWT so /callback can verify the two match.</summary>
    public string StateCsrfCookieName { get; set; } = "auth_state_csrf";

    /// <summary>Name of the HttpOnly cookie that binds a pending registration to the browser that signed
    /// in. /oauth/callback sets it when a new person has proved their address, and /exchange and
    /// /register find the registration only with it, so the state in the URL is of no use in another
    /// browser. It lasts as long as the pending registration, ten minutes.</summary>
    public string RegistrationCookieName { get; set; } = "auth_registration";

    /// <summary>What every SAML provider shares: the app's entity ID, and its signing certificate and
    /// key. Required before a SAML provider can be added in the admin area.</summary>
    public SamlOptions Saml { get; set; } = new();

    // Keyed by provider id (e.g. "google", "github") so flat secret keys are stable
    // regardless of ordering: AuthStack:Providers:google:ClientSecret never shifts index.
    // Compared without regard to case, as configuration keys are: "GitHub" there is the provider that
    // looks itself up as "github", and with an ordinal dictionary it threw KeyNotFoundException and took
    // down every OAuth route.
    public Dictionary<string, ProviderEntry> Providers
    {
        get => _providers;
        set => _providers = new Dictionary<string, ProviderEntry>(value, StringComparer.OrdinalIgnoreCase);
    }
}
