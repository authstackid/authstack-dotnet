using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Statistics;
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
    private static readonly JsonSerializerOptions AdminJson = new(JsonSerializerDefaults.Web);

    // AdminEndpoints is static, and a static type cannot be an ILogger<T> type argument — this
    // otherwise-unused type only exists to give injected loggers here a stable category name.
    private sealed class LogCategory;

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
        adminGroup.MapGet("", () => ServePage(prefix)).AddEndpointFilter(NoStoreFilterAsync);
        adminGroup.MapGet("{**path}", () => ServePage(prefix)).AddEndpointFilter(NoStoreFilterAsync);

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
        api.MapGet("users", GetUsers);
        api.MapGet("users/{userId}", GetUser);
        api.MapPost("users/{userId}/lock", LockUser);
        api.MapPost("users/{userId}/unlock", UnlockUser);
        api.MapPost("users/{userId}/sessions/sign-out-everywhere", SignOutEverywhere);
        api.MapDelete("users/{userId}/sessions/{fingerprint}", RevokeSession);
        api.MapGet("stats", GetStats);
        api.MapPost("setup/backfill", RunBackfill);
    }

    // ── Page and assets ──────────────────────────────────────────────────────────

    /// <summary>Streams the embedded page, substituting the one per-request value it carries — the
    /// mount point deep links resolve their relatively-referenced assets against — so the resource
    /// itself stays a byte-for-byte frozen copy of what authstack-ui built.</summary>
    private static IResult ServePage(string prefix)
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
            .Replace("%ADMIN_VERSION_PLAIN%", AdminVersion);
        return Results.Content(html, "text/html; charset=utf-8");
    }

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
    /// secret itself, only whether one is set and a fingerprint (see Fingerprint) an admin can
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
                    type = kv.Value.Type,
                    configured = kv.Value.IsConfigured,
                    registered = registeredIds.Contains(kv.Key),
                    clientId = kv.Value.ClientId,
                    clientSecretFingerprint = string.IsNullOrEmpty(kv.Value.ClientSecret)
                        ? null
                        : Fingerprint(kv.Value.ClientSecret),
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
                useHashCallback = opts.UseHashCallback,
                refreshCookieName = opts.RefreshCookieName,
                useAccessTokenCookie = opts.UseAccessTokenCookie,
                accessTokenCookieName = opts.AccessTokenCookieName,
            },
        }, AdminJson);
    }

    /// <summary>Newest-first, 25 a page (fixed — no client-supplied page size), or an exact match
    /// when email or userId is given. Same {users, nextCursor} envelope either way so the page
    /// doesn't need two response shapes.</summary>
    private static async Task<IResult> GetUsers(
        IAuthStackUserQuery userQuery, string? email, string? userId, string? cursor)
    {
        if (!string.IsNullOrWhiteSpace(email))
            return Results.Json(await SingleResultAsync(userQuery.FindByEmailAsync(email)), AdminJson);

        if (!string.IsNullOrWhiteSpace(userId))
            return Results.Json(await SingleResultAsync(userQuery.FindByIdAsync(userId)), AdminJson);

        var page = await userQuery.ListNewestFirstAsync(cursor);
        return Results.Json(new { users = page.Users.Select(ToUserSummary), nextCursor = page.NextCursor }, AdminJson);

        async Task<object> SingleResultAsync(Task<AuthStackUser?> lookup)
        {
            var user = await lookup;
            object[] users = user is null ? [] : [ToUserSummary(user)];
            return new { users, nextCursor = (string?)null };
        }
    }

    /// <summary>Profile, provider identities with first/last seen, active sessions (never the
    /// session id itself, only a short fingerprint — see Fingerprint), and recent admin activity
    /// against this user.</summary>
    private static async Task<IResult> GetUser(
        string userId, IAuthStackUserQuery userQuery, IAuthStackSessionQuery sessionQuery, IAuthStackAuditStore audit)
    {
        var user = await userQuery.FindByIdAsync(userId);
        if (user is null)
            return Results.NotFound();

        var sessions = await sessionQuery.GetActiveSessionsAsync(userId);
        var auditHistory = await audit.GetForUserAsync(userId);
        return Results.Json(new
        {
            userId = user.UserId,
            email = user.Email,
            name = user.Name,
            createdAt = user.CreatedAt,
            lastLoginAt = user.LastLoginAt,
            lockedAt = user.LockedAt,
            lockedBy = user.LockedBy,
            lockReason = user.LockReason,
            identities = user.Identities.Select(kv => new
            {
                provider = kv.Key,
                firstSeenAt = kv.Value.FirstSeenAt,
                lastSeenAt = kv.Value.LastSeenAt,
            }),
            sessions = sessions.Select(s => new
            {
                fingerprint = Fingerprint(s.SessionId),
                provider = s.Provider,
                loginAt = s.LoginAt,
                expiresAt = s.ExpiresAt,
            }),
            auditHistory = auditHistory.Select(a => new
            {
                actorId = a.ActorId,
                action = a.Action,
                detail = a.Detail,
                createdAt = a.CreatedAt,
            }),
        }, AdminJson);
    }

    /// <summary>Body for the lock endpoint — reason is optional and admin-entered, never shown to
    /// the locked user.</summary>
    private record LockRequest(string? Reason);

    private static async Task<IResult> LockUser(
        string userId, LockRequest? body, HttpContext context, IAuthStackUserAdmin userAdmin)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var result = await userAdmin.LockAsync(userId, actorId, body?.Reason);
        return result switch
        {
            UserAdminResult.Success => Results.NoContent(),
            UserAdminResult.NotFound => Results.NotFound(),
            UserAdminResult.CannotLockSelf => Results.Json(
                new { error = "cannot_lock_self", message = "You cannot lock your own account." },
                AdminJson,
                statusCode: StatusCodes.Status400BadRequest),
            _ => Results.Problem(statusCode: StatusCodes.Status500InternalServerError),
        };
    }

    private static async Task<IResult> UnlockUser(string userId, HttpContext context, IAuthStackUserAdmin userAdmin)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var result = await userAdmin.UnlockAsync(userId, actorId);
        return result == UserAdminResult.NotFound ? Results.NotFound() : Results.NoContent();
    }

    /// <summary>Signs the user out of every device at once — the same DeleteAllForUserAsync a lock
    /// uses, callable on its own without locking the account.</summary>
    private static async Task<IResult> SignOutEverywhere(
        string userId, HttpContext context, IAuthStackUserQuery userQuery, IAuthStackSessionStore sessions,
        IAuthStackAuditStore audit, ILogger<LogCategory> logger)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var user = await userQuery.FindByIdAsync(userId);
        if (user is null)
            return Results.NotFound();

        await sessions.DeleteAllForUserAsync(userId);

        try { await audit.RecordAsync(new AuditEntry(userId, actorId, "sign_out_everywhere", null, DateTimeOffset.UtcNow.ToString("O"))); }
        catch (Exception ex) { logger.LogWarning(ex, "Audit log write failed for user {UserId}", userId); }

        return Results.NoContent();
    }

    /// <summary>Revokes one session, named by the fingerprint the User page showed — never the
    /// session id, which the admin API never returns (see Fingerprint).</summary>
    private static async Task<IResult> RevokeSession(
        string userId, string fingerprint, HttpContext context, IAuthStackSessionQuery sessionQuery,
        IAuthStackSessionStore sessions, IAuthStackAuditStore audit, ILogger<LogCategory> logger)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var active = await sessionQuery.GetActiveSessionsAsync(userId);
        var match = active.FirstOrDefault(s => Fingerprint(s.SessionId) == fingerprint);
        if (match is null)
            return Results.NotFound();

        await sessions.DeleteAsync(match.SessionId);

        try { await audit.RecordAsync(new AuditEntry(userId, actorId, "revoke_session", fingerprint, DateTimeOffset.UtcNow.ToString("O"))); }
        catch (Exception ex) { logger.LogWarning(ex, "Audit log write failed for user {UserId}", userId); }

        return Results.NoContent();
    }

    /// <summary>The dashboard's cards: the current period's flow (new sign-ups, sign-ins by method,
    /// active users) beside the all-time stock (total users). No compare bucket — every figure here
    /// is either a stock or the interval's own arrivals, so there is nothing to diff against.</summary>
    private static async Task<IResult> GetStats(
        string? period, IAuthStackStatsStore stats, IAuthStackUserQuery userQuery, IServiceProvider services)
    {
        var currentPeriod = string.IsNullOrWhiteSpace(period)
            ? DateTimeOffset.UtcNow.ToString("yyyy-MM-dd")
            : period;
        var current = await stats.GetAsync(currentPeriod);
        var allTime = currentPeriod == "all-time" ? current : await stats.GetAsync("all-time");

        // No sign-up history recorded yet is either a brand-new deployment (nothing to rebuild) or
        // one turning the admin area on for the first time against existing users (needs the
        // one-time backfill) — the two are told apart by whether any user actually exists.
        var needsSetup = false;
        if (GetCounter(allTime, "SignUps") == 0)
        {
            var anyUsers = await userQuery.ListNewestFirstAsync(null, pageSize: 1);
            needsSetup = anyUsers.Users.Count > 0;

            // The check above still misses its own worst case: on a backend whose "newest first"
            // listing depends on an index some rows lack (DynamoDB's created-index — see
            // IAuthStackUserReindex), it is exactly the rows needing reindexing that
            // ListNewestFirstAsync cannot see. If every user is affected, that query returns empty
            // and the check above wrongly concludes there is nothing to set up. Ask the backend
            // directly, off the base table rather than the index — only reached here, inside the
            // same SignUps-is-zero gate, so a healthy stage with real sign-up history never pays for
            // this scan.
            if (!needsSetup)
            {
                var reindex = services.GetService<IAuthStackUserReindex>();
                if (reindex is not null)
                    needsSetup = await reindex.HasUnindexedUsersAsync();
            }
        }

        return Results.Json(new
        {
            period = currentPeriod,
            current = ToStatsSummary(current),
            allTime = ToStatsSummary(allTime),
            // A live gauge (currently locked), not a period figure — one number, not split
            // across current/allTime like the flow counters above.
            lockedUsers = GetCounter(allTime, "Locked"),
            needsSetup,
        }, AdminJson);
    }

    private static object ToStatsSummary(StatsSnapshot snapshot) => new
    {
        signUps = GetCounter(snapshot, "SignUps"),
        activeUsers = GetCounter(snapshot, "ActiveUsers"),
    };

    private static long GetCounter(StatsSnapshot snapshot, string name) =>
        snapshot.Counters.TryGetValue(name, out var value) ? value : 0;

    /// <summary>The one-time setup job: reindexes any DynamoDB user rows saved before the created-
    /// index GSI existed (a no-op on backends without that gap), then rebuilds every period's
    /// SignUps count from each user's CreatedAt, the current Locked count from each user's LockedAt
    /// (both a SET, not an ADD, so running it again changes nothing), and each user's ActiveUsers
    /// membership in whichever buckets their current LastLoginAt falls into (an idempotent ADD, so a
    /// second run adds nothing new either). Only the latest sign-in is ever stored, so this cannot
    /// recover a period the user was active in before their most recent one — but it does turn a
    /// stale LastLoginAt (set outside a real sign-in, or recorded before this counter existed) into a
    /// correct ActiveUsers count for whatever periods are current as of that moment, self-healing the
    /// same way Locked does for a failed IncrementAsync call in LockAsync/UnlockAsync.</summary>
    private static async Task<IResult> RunBackfill(
        IAuthStackUserQuery userQuery, IAuthStackStatsStore stats, IServiceProvider services)
    {
        var reindex = services.GetService<IAuthStackUserReindex>();
        var reindexed = reindex is null ? 0 : await reindex.ReindexMissingAsync();

        var signUpsByPeriod = new Dictionary<string, long>();
        var lockedCount = 0L;
        var scanned = 0;
        string? cursor = null;
        do
        {
            var page = await userQuery.ListNewestFirstAsync(cursor, pageSize: 200);
            var activeUserWrites = new List<Task>();
            foreach (var user in page.Users)
            {
                if (user.LockedAt is not null)
                    lockedCount++;

                if (DateTimeOffset.TryParse(user.LastLoginAt, out var lastLoginAt))
                {
                    var activePeriods = StatsPeriods.BucketsFor(lastLoginAt).Select(b => b.Key).ToList();
                    activeUserWrites.Add(stats.RecordActiveUserAsync(activePeriods, user.UserId));
                }

                if (!DateTimeOffset.TryParse(user.CreatedAt, out var createdAt))
                    continue;
                foreach (var bucket in StatsPeriods.BucketsFor(createdAt))
                    signUpsByPeriod[bucket.Key] = signUpsByPeriod.GetValueOrDefault(bucket.Key) + 1;
                scanned++;
            }
            await Task.WhenAll(activeUserWrites);
            cursor = page.NextCursor;
        } while (cursor is not null);

        var updates = signUpsByPeriod
            .Select(kv => new StatsCounterUpdate(kv.Key, "SignUps", kv.Value))
            .Append(new StatsCounterUpdate("all-time", "Locked", lockedCount))
            .ToList();
        await stats.SetAsync(updates);

        return Results.Json(new { reindexed, usersScanned = scanned }, AdminJson);
    }

    private static object ToUserSummary(AuthStackUser user) => new
    {
        userId = user.UserId,
        email = user.Email,
        name = user.Name,
        createdAt = user.CreatedAt,
        lastLoginAt = user.LastLoginAt,
        lockedAt = user.LockedAt,
        providers = user.Identities.Keys,
    };

    /// <summary>First 8 hex characters of a value's SHA-256 — tells two secrets apart, or confirms
    /// they match, without ever putting either one on screen. Used both for a session id (User
    /// page's active sessions) and a provider's client secret (GetConfig).</summary>
    private static string Fingerprint(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..8].ToLowerInvariant();

    /// <summary>AuthStack authenticates its own admin API: it issued the bearer token, so it
    /// validates it with its own key and sets HttpContext.User before calling AllowAccess, without
    /// relying on the app's own JWT bearer setup. Three answers: no session (401) names FrontendUrl
    /// to sign in to the app first; signed in but refused (403); allowed calls through.</summary>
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
            var frontendUrl = http.RequestServices.GetRequiredService<IOptions<AuthStackOptions>>().Value.FrontendUrl;
            return Results.Json(
                new { status = "sign_in_required", signInUrl = frontendUrl },
                AdminJson,
                statusCode: StatusCodes.Status401Unauthorized);
        }

        http.User = principal;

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
