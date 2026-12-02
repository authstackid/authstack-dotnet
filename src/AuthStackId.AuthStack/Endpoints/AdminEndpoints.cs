using System.Net;
using System.Reflection;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Maps the admin area AuthStackBuilder.AddAdmin() turns on: a library-owned page served from
/// embedded resources, and a small bearer-authenticated JSON API behind it. Mapped from
/// AuthEndpoints.MapOAuthRoutes — see AddAdminRoutes.</summary>
internal static class AdminEndpoints
{
    // Logical names assigned to the embedded files by the csproj's EmbeddedResource LogicalName —
    // forward-slash, not the dot-mangled default MSBuild would otherwise produce from the folder path.
    private const string ResourceRoot = "authstack-admin/";
    private static readonly Assembly ResourceAssembly = typeof(AdminEndpoints).Assembly;

    // The page's own contract, not the app's: an app that set PascalCase names or string enums for
    // its own API must not change what this page reads.
    internal static readonly JsonSerializerOptions AdminJson = new(JsonSerializerDefaults.Web);

    // AdminEndpoints is static, and a static type cannot be an ILogger<T> type argument — this
    // otherwise-unused type only exists to give injected loggers here a stable category name.
    internal sealed class LogCategory;

    // The package version this build was packed with (e.g. "0.5.6" — see vendor/README.md's "always
    // bump" rule), stamped into every asset URL ServePage renders. It is never used to look an asset
    // up — ServeAsset ignores it — only to change the URL on every release, which is what lets
    // ServeAsset hand out a cache header good for a year: the URL, not the header, is what expires.
    // A git-checkout build (every local build, packed or not) has the SDK append the full 40-char
    // commit hash after a "+" — shortened to git's own short-sha length, which is still effectively
    // unique for cache-busting and reads as a version rather than a wall of hex.
    private static readonly string AdminVersion = ShortenGitSha(
        ResourceAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? "0");

    private static string ShortenGitSha(string version)
    {
        var plus = version.IndexOf('+');
        if (plus < 0 || version.Length - plus - 1 <= 8)
            return version;
        return version[..(plus + 1)] + version.Substring(plus + 1, 8);
    }

    /// <summary>Maps the admin routes onto the {prefix} group when AddAdmin was called with
    /// AllowAccess configured; otherwise maps nothing and logs why.</summary>
    public static void AddAdminRoutes(IEndpointRouteBuilder group, string prefix, IServiceProvider services)
    {
        var admin = services.GetService<AdminOptions>();
        if (admin is null)
            return; // AddAdmin was never called — no admin area intended, nothing to say.

        if (admin.AccessCheck is null)
        {
            services.GetRequiredService<ILoggerFactory>()
                .CreateLogger("AuthStackId.AuthStack.Admin")
                .LogWarning(
                    "AddAdmin was called without AllowAccess(...); the admin area at {Prefix}/admin is not mapped.",
                    prefix);
            return;
        }

        // Unlike a missing AllowAccess — a valid "no admin area wanted" state — a store that can't
        // answer the Users/User pages once the area IS wanted is a boot failure, the same reasoning
        // AuthStackOptionsValidator applies to a misconfigured provider: better caught at startup
        // than as a per-request surprise. AddDynamoStores/AddInMemoryStores/AddEphemeralStoresRedis
        // register both query interfaces already; only a custom store can be missing one.
        var missing = new List<string>();
        if (services.GetService<IAuthStackUserQuery>() is null)
            missing.Add("IAuthStackUserQuery (the Users page's listing and search)");
        if (services.GetService<IAuthStackSessionQuery>() is null)
            missing.Add("IAuthStackSessionQuery (the User page's active sessions)");
        if (missing.Count > 0)
            throw new InvalidOperationException(
                "AddAdmin requires " + string.Join(" and ", missing) +
                " to be registered. Implement it on your custom store and register it alongside " +
                "IAuthStackUserStore/IAuthStackSessionStore, or use one of the built-in stores, " +
                "which register both automatically.");

        var adminGroup = group.MapGroup("admin").AddEndpointFilter(SecurityHeadersFilterAsync);

        // Same HTML for every path below /admin, so client-side deep links (e.g. /admin/users) work
        // on a hard reload. The page is safe to serve to anyone — it is code with no data. Never
        // cached: it is what carries AdminVersion to the browser, so a stale copy would keep
        // pointing at assets a newer release has already replaced.
        adminGroup.MapGet("", (IOptions<AuthStackOptions> options, HttpContext context) => ServePage(prefix, AdminFrontend(context, options.Value)))
            .AddEndpointFilter(NoStoreFilterAsync);
        adminGroup.MapGet("{**path}", (IOptions<AuthStackOptions> options, HttpContext context) => ServePage(prefix, AdminFrontend(context, options.Value)))
            .AddEndpointFilter(NoStoreFilterAsync);

        // Mapped before the catch-all page route above only in source order; ASP.NET routing picks
        // the more specific literal-segment match regardless of registration order, so this always
        // wins for paths under assets/ even though it is declared after. {version} is part of the
        // route only so the URL changes on every release — see AdminVersion and
        // LongLivedCacheFilterAsync — ServeAsset never reads it.
        adminGroup.MapGet("assets/{version}/{**path}", (string path) => ServeAsset(path))
            .AddEndpointFilter(LongLivedCacheFilterAsync);

        var api = adminGroup.MapGroup("api")
            .AddEndpointFilter(NoStoreFilterAsync)
            .AddEndpointFilter((ctx, next) => AuthorizeAdminApiAsync(ctx, next, admin));

        api.MapGet("self", GetSelf);
        api.MapGet("config", GetConfig);
        api.MapGet("users", AdminUsersEndpoints.GetUsers);
        api.MapGet("users/{userId}", AdminUsersEndpoints.GetUser);
        api.MapPost("users/{userId}/lock", AdminUsersEndpoints.LockUser);
        api.MapPost("users/{userId}/unlock", AdminUsersEndpoints.UnlockUser);
        api.MapPost("users/{userId}/sessions/sign-out-everywhere", AdminUsersEndpoints.SignOutEverywhere);
        api.MapDelete("users/{userId}/sessions/{fingerprint}", AdminUsersEndpoints.RevokeSession);
        api.MapGet("stats", AdminStatsEndpoints.GetStats);
        api.MapPost("setup/backfill", AdminStatsEndpoints.RunBackfill);
        api.MapGet("saml/{provider}", (
            string provider, SamlProviders providers, IAuthStackSamlAttemptStore store, IOptions<AuthStackOptions> options,
            TimeProvider time, HttpContext context) =>
            AdminSamlEndpoints.GetProvider(provider, prefix, providers, store, options, time, context));
        api.MapGet("saml/{provider}/attempts/{reference}", AdminSamlEndpoints.FindAttempt);
    }

    // ── Page and assets ──────────────────────────────────────────────────────────

    /// <summary>Streams the embedded page, substituting the per-request values it carries — the
    /// mount point deep links resolve their relatively-referenced assets against, the version, and
    /// the app's address — so the resource itself stays a byte-for-byte frozen copy of what
    /// authstack-ui built.</summary>
    private static IResult ServePage(string prefix, string frontendUrl)
    {
        using var stream = ResourceAssembly.GetManifestResourceStream(ResourceRoot + "index.html");
        if (stream is null)
            return Results.NotFound();

        using var reader = new StreamReader(stream);
        var trimmed = prefix.Trim('/');
        var html = reader.ReadToEnd()
            // An empty prefix must not give "//admin/": a protocol-relative URL that would send every
            // asset request to a host named "admin".
            .Replace("%ADMIN_BASE%", trimmed.Length == 0 ? "/admin/" : $"/{trimmed}/admin/")
            // URL-escaped for the asset path segment; %ADMIN_VERSION_PLAIN% carries the same string
            // unescaped for the <admin-app version="..."> attribute — a plain HTML attribute is not
            // a URL, and reusing the escaped form there turned "+" into a literal "%2B" on screen.
            .Replace("%ADMIN_VERSION%", Uri.EscapeDataString(AdminVersion))
            .Replace("%ADMIN_VERSION_PLAIN%", AdminVersion)
            // Where the page's "Go to sign-in" leads. A page with no session cannot read it from the
            // config, which sits behind the admin check. It is an HTML attribute value, so it is
            // encoded; the same address the sign-in redirects use.
            .Replace("%ADMIN_FRONTEND_URL%", WebUtility.HtmlEncode(frontendUrl));
        return Results.Content(html, "text/html; charset=utf-8");
    }

    /// <summary>The app's address that the admin page's "Go to sign-in" leads to: the frontend of the site
    /// the page is served on, or of the first site when it is served on none of them. A link the admin
    /// follows, never a redirect with a secret, so the first site will do, and the page served on the backend's
    /// own address is no misconfiguration to report.</summary>
    private static string AdminFrontend(HttpContext context, AuthStackOptions options) =>
        (AuthStackSite.Find(context, options) ?? AuthStackSite.All(options)[0]).FrontendBase;

    private static IResult ServeAsset(string path)
    {
        // Not a filesystem lookup — an unknown name simply misses the fixed, compiled-in resource
        // set, so path traversal through `path` is not a concern here.
        var stream = ResourceAssembly.GetManifestResourceStream(ResourceRoot + "assets/" + path);
        if (stream is null)
            return Results.NotFound();

        var contentType = path switch
        {
            _ when path.EndsWith(".js", StringComparison.OrdinalIgnoreCase) => "text/javascript; charset=utf-8",
            _ when path.EndsWith(".css", StringComparison.OrdinalIgnoreCase) => "text/css; charset=utf-8",
            _ => "application/octet-stream",
        };
        return Results.Stream(stream, contentType);
    }

    // ── Admin API ─────────────────────────────────────────────────────────────────

    private static IResult GetSelf(HttpContext context) =>
        Results.Json(
            new
            {
                email = context.User.FindFirst("email")?.Value,
                name = context.User.FindFirst("name")?.Value,
            },
            AdminJson);

    /// <summary>The OAuth provider roster as configured for this deployment — never the client
    /// secret itself, only whether one is set and a fingerprint (see SecretFingerprint) an admin can
    /// compare across environments to confirm two deployments load the same value, without either
    /// ever showing any of its actual characters. The client id is not similarly withheld: it
    /// already travels to the browser in every authorization-code redirect this app sends, so
    /// nothing here adds to what a look at that URL already reveals. Excludes "magic-link": it
    /// shares the Providers dictionary (see AuthStackOptionsValidator) but isn't an OAuth provider —
    /// its ClientId/ClientSecret are always empty, and its real settings (FromAddress, Sender) live
    /// on a different options type entirely. Also returns the non-secret session/token settings
    /// (JwtIssuer, cookie names, session lifetimes, ...) that shape sign-in behaviour, so a redirect
    /// or callback-URL bug can be checked here instead of by reading deployed config.</summary>
    private static IResult GetConfig(IOptions<AuthStackOptions> options, IEnumerable<IAuthStackOAuthProvider> providers)
    {
        // The true "did this entry actually become a working provider" answer — ServiceCollectionExtensions
        // only registers an IAuthStackOAuthProvider for an entry it recognizes (a known id, or Type
        // "oidc" with a valid MetadataAddress); an entry with credentials but a misspelled or
        // unsupported Type is silently skipped there, and this is what catches that here instead of
        // only at the next OAuth attempt against it.
        var registeredIds = providers.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var opts = options.Value;

        return Results.Json(new
        {
            providers = opts.Providers
                .Where(kv => !kv.Key.Equals("magic-link", StringComparison.OrdinalIgnoreCase))
                .Select(kv => new
                {
                    id = kv.Key,
                    // Read without regard to case, so "SAML" is a SAML entry, and the page links it as one.
                    type = kv.Value.IsSaml ? "saml" : kv.Value.Type,
                    // A SAML entry has no client id or secret, and startup refuses one that couldn't be built,
                    // so an entry that is here is a working provider.
                    configured = kv.Value.IsConfigured || kv.Value.IsSaml,
                    registered = kv.Value.IsSaml || registeredIds.Contains(kv.Key),
                    clientId = kv.Value.ClientId,
                    clientSecretFingerprint = string.IsNullOrEmpty(kv.Value.ClientSecret)
                        ? null
                        : SecretFingerprint.Of(kv.Value.ClientSecret),
                    tenant = kv.Value.Type == "oidc" ? kv.Value.Tenant : null,
                }),
            settings = new
            {
                jwtIssuer = opts.JwtIssuer,
                jwtAudience = opts.JwtAudience,
                accessTokenMinutes = opts.AccessTokenMinutes,
                sessionIdleMinutes = opts.SessionIdleMinutes,
                sessionAbsoluteMinutes = opts.SessionAbsoluteMinutes,
                rotationGraceSeconds = opts.RotationGraceSeconds,
                flows = opts.Flows.ToString(),
                frontendUrl = opts.FrontendUrl,
                backendUrl = opts.BackendUrl,
                sites = opts.Sites.Select(site => new { frontendUrl = site.FrontendUrl, backendUrl = site.BackendUrl }),
                useHashCallback = opts.UseHashCallback,
                refreshCookieName = opts.RefreshCookieName,
                useAccessTokenCookie = opts.UseAccessTokenCookie,
                accessTokenCookieName = opts.AccessTokenCookieName,
            },
        }, AdminJson);
    }

    /// <summary>AuthStack authenticates its own admin API: it issued the bearer token, so it
    /// validates it with its own key and sets HttpContext.User before calling AllowAccess, without
    /// relying on the app's own JWT bearer setup. Four answers: no session (401) names the app's
    /// address to sign in to first, as <see cref="AdminFrontend"/> picks it; a locked user (403
    /// user_locked), before AllowAccess is asked; signed in but refused (403); allowed calls through.</summary>
    private static async ValueTask<object?> AuthorizeAdminApiAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next, AdminOptions admin)
    {
        var http = context.HttpContext;
        var auth = http.RequestServices.GetRequiredService<IAuthService>();

        var header = http.Request.Headers.Authorization.ToString();
        const string bearerPrefix = "Bearer ";
        var principal = header.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase)
            ? auth.ValidateAccessToken(header[bearerPrefix.Length..].Trim())
            : null;

        if (principal is null)
        {
            var frontendUrl = AdminFrontend(http, http.RequestServices.GetRequiredService<IOptions<AuthStackOptions>>().Value);
            return Results.Json(
                new { status = "sign_in_required", signInUrl = frontendUrl },
                AdminJson,
                statusCode: StatusCodes.Status401Unauthorized);
        }

        http.User = principal;

        // A lock ends the admin's sessions, but the access token they hold stays valid until it
        // expires, so the user is read on every call, as the passkey routes do: admin calls are few.
        // ValidateAccessToken answers only for a token that names a user (AccessTokenValidation.NamesUser).
        var userId = principal.FindFirst(AccessTokenValidation.UserIdClaim)!.Value;
        var user = await http.RequestServices.GetRequiredService<IAuthStackUserStore>().GetAsync(userId);
        if (user?.LockedAt is not null)
            return Results.Json(
                new { status = AuthStackErrorCodes.UserLocked }, AdminJson, statusCode: StatusCodes.Status403Forbidden);

        if (!await admin.AccessCheck!(http))
            return Results.Json(new { status = "forbidden" }, AdminJson, statusCode: StatusCodes.Status403Forbidden);

        return await next(context);
    }

    // ── Headers ───────────────────────────────────────────────────────────────────

    /// <summary>Applied to every admin response: the portal's CloudFront headers only cover the S3
    /// behavior, not /authstack/*, so nothing else would add these.</summary>
    private static async ValueTask<object?> SecurityHeadersFilterAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var response = context.HttpContext.Response;
        response.OnStarting(() =>
        {
            response.Headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'";
            response.Headers["X-Content-Type-Options"] = "nosniff";
            response.Headers["Referrer-Policy"] = "no-referrer";
            return Task.CompletedTask;
        });
        return await next(context);
    }

    private static async ValueTask<object?> NoStoreFilterAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var response = context.HttpContext.Response;
        response.OnStarting(() =>
        {
            response.Headers.CacheControl = "no-store";
            return Task.CompletedTask;
        });
        return await next(context);
    }

    /// <summary>Applied only to the versioned asset route: a file that was found is safe to cache for
    /// a year, at the browser and at CloudFront (see the /authstack/admin/assets/* behavior in the
    /// portal's ui-stack.ts), because the {version} path segment guarantees the URL itself changes
    /// whenever the content does — see AdminVersion. A miss is not cached at all: kept for a year at a
    /// CDN, a 404 from a deploy still rolling out would outlive the file arriving.</summary>
    private static async ValueTask<object?> LongLivedCacheFilterAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var response = context.HttpContext.Response;
        response.OnStarting(() =>
        {
            response.Headers.CacheControl = response.StatusCode == StatusCodes.Status200OK
                ? "public, max-age=31536000, immutable"
                : "no-store";
            return Task.CompletedTask;
        });
        return await next(context);
    }
}
