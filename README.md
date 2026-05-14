# Codesense.AuthStack

OAuth integration layer for ASP.NET Core. Pair with @codesensedev/authstack-ui to get ready-to-use sign-in components for web apps. Supports GitHub, Google, and Microsoft.

## Installation

```bash
dotnet add package Codesense.AuthStack
```

> **GitHub Packages** — this package is published to GitHub Packages. Add the following to your `nuget.config`:
> ```xml
> <packageSources>
>   <add key="github" value="https://nuget.pkg.github.com/codesensedev/index.json" />
> </packageSources>
> <packageSourceCredentials>
>   <github>
>     <add key="Username" value="YOUR_GITHUB_USERNAME" />
>     <add key="ClearTextPassword" value="%GITHUB_TOKEN%" />
>   </github>
> </packageSourceCredentials>
> ```

## Quick start

```csharp
// Program.cs
builder.Services.AddAuthStack(builder.Configuration)
    .AddInMemoryStores()           // swap for .AddDynamoStores() in production
    .WithHooks<AppAuthHooks>();    // optional — omit if you have no lifecycle hooks

var app = builder.Build();
app.MapOAuthRoutes("api/v1/auth");
```

## Configuration

All settings live under the `AuthStack` section in `appsettings.json`:

```json
{
  "AuthStack": {
    "JwtSecret":       "a-random-string-at-least-32-chars",
    "JwtIssuer":       "https://your-api.example.com",
    "FrontendUrl":     "https://your-app.example.com",
    "Google": {
      "ClientId":      "...",
      "ClientSecret":  "..."
    },
    "GitHub": {
      "ClientId":      "...",
      "ClientSecret":  "..."
    },
    "Microsoft": {
      "ClientId":      "...",
      "ClientSecret":  "...",
      "Tenant":        "common"
    }
  }
}
```

**Required fields** — startup validation rejects missing or insecure values:

| Field | Requirement |
|-------|-------------|
| `JwtSecret` | At least 32 characters — use a cryptographically random value |
| `JwtIssuer` | Must not be empty |
| `FrontendUrl` or `CallbackBaseUrl` | At least one must be set — prevents open-redirect via a spoofed `Host` header |

**Optional fields:**

| Field | Default | Description |
|-------|---------|-------------|
| `JwtAudience` | _(empty)_ | JWT audience claim |
| `AccessTokenMinutes` | `15` | Access token lifetime |
| `RefreshTokenDays` | `30` | Refresh session lifetime |
| `RefreshCookieName` | `auth_rt` | Name of the HttpOnly refresh cookie |
| `UseAccessTokenCookie` | `false` | Issue access token as HttpOnly cookie instead of response body |
| `AccessTokenCookieName` | `auth_at` | Name of the HttpOnly access-token cookie when `UseAccessTokenCookie` is true |
| `UseHashCallback` | `false` | Use `/#/auth/callback?nonce=` for hash-routed SPAs |
| `CallbackBaseUrl` | _(empty)_ | Base URL for building the OAuth callback URI (e.g. `https://api.example.com`) |
| `FrontendUrl` | _(empty)_ | Frontend origin to redirect to after OAuth (defaults to `CallbackBaseUrl`) |
| `Flows` | `Web` | Which flows to enable: `Web`, `Extension`, or `Web,Extension` |

Provider sections without a `ClientId` are silently skipped.

## Storage

### In-memory (development and testing)

```csharp
.AddInMemoryStores()
```

State is not persisted across restarts. Not suitable for production.

### DynamoDB (production)

Register an `IAmazonDynamoDB` client first (e.g. via `AWSSDK.Extensions.NETCore.Setup`), then:

```csharp
.AddDynamoStores(opt => opt.TablePrefix = "myapp-")
```

The prefix is prepended to every table name: `myapp-users`, `myapp-sessions`, `myapp-states`. AWS credentials are resolved via the standard SDK credential chain (instance profile, environment variables, etc.).

### Custom storage

Implement any of the store interfaces to use a different backend:

```csharp
public class PostgresIdentityStore : IAuthStackIdentityStore { ... }
public class RedisSessionStore : IAuthStackSessionStore { ... }
public class RedisStateStore : IAuthStackStateStore { ... }
```

Register them directly in DI — they take precedence over built-in implementations.

## Hooks

```csharp
public class AppAuthHooks : IAuthStackHooks
{
    public async Task<AuthStackResult> OnSignedInAsync(AuthStackIdentity identity, string provider, bool isNew)
    {
        if (isNew)
        {
            // provision app-specific records for new users
        }

        // return AuthStackResult.Redirect("/onboarding") to override the post-sign-in destination
        return AuthStackResult.Default();
    }

    public Task OnSignedOutAsync(string userId, string provider)
    {
        // clean up app-specific session state
        return Task.CompletedTask;
    }
}
```

Register the hooks class during setup:

```csharp
builder.Services.AddAuthStack(builder.Configuration)
    .AddInMemoryStores()
    .WithHooks<AppAuthHooks>();
```

`isNew` is `true` on the first sign-in after registration, letting you provision app records without coupling that logic to AuthStack internals.

## Endpoints

All endpoints are mounted under the prefix passed to `MapOAuthRoutes`.

| Method | Path | Description |
|--------|------|-------------|
| GET | `{prefix}/login?provider=` | Redirect to OAuth provider |
| GET | `{prefix}/callback` | OAuth callback — issues nonce or redirects to registration |
| GET | `{prefix}/exchange?state=` | Exchange nonce for tokens |
| POST | `{prefix}/register` | Confirm opt-in registration |
| POST | `{prefix}/refresh` | Rotate refresh session |
| POST | `{prefix}/logout` | Revoke session |
| GET | `{prefix}/ext-connect?provider=&state=` | Extension flow only — initiate OAuth for a browser extension |

### Exchange response

`/exchange` returns a `status` field:

| Status | Meaning |
|--------|---------|
| `ok` | Authenticated — access token in response body (or `{ accessTokenInCookie: true }` if `UseAccessTokenCookie` is true) |
| `registration_required` | New user — redirect to registration UI |
| `pending` | Extension flow OAuth not yet complete — poll again |

### Error shape

All endpoints return a consistent error body:

```json
{ "error": "token_expired", "message": "The token has expired." }
```

## Identity model

AuthStack stores three record types in its own namespaced tables — no collision with your schema:

| Type | Fields |
|------|--------|
| `AuthStackIdentity` | `UserId`, `Email`, `DisplayName`, `Providers`, `CreatedAt`, `LastLoginAt` |
| `AuthStackSession` | `UserId`, `Provider`, `RefreshToken`, `ExpiresAt` |
| `AuthStackState` | transient OAuth/registration bridge, TTL-enforced |

Email is canonical — the same email authenticated via Google and GitHub resolves to the same `AuthStackIdentity`.

## Opt-in registration

AuthStack does not auto-create identity records on first sign-in. New users go through a registration step:

1. User completes OAuth — AuthStack verifies the email
2. New user → state stored, frontend redirected to registration UI
3. User confirms their display name → `POST /register` creates the identity and issues tokens
4. `OnSignedInAsync` fires with `isNew: true`

## Access token as cookie

Set `UseAccessTokenCookie: true` to issue the access token as an HttpOnly cookie instead of a response body field. The response body becomes `{ "accessTokenInCookie": true }`. Configure the frontend accordingly — there is no auto-detection.

Cookie attributes: `HttpOnly; Secure; SameSite=Lax; Path=/`.

## License

See [LICENSE](./LICENSE). Community keys (free) available at codesense.dev/authstack.
