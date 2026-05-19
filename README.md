# AuthStackId.AuthStack

OAuth integration layer for ASP.NET Core. Pair with @authstackid/authstack-ui to get ready-to-use sign-in components for web apps. Supports GitHub, Google, and Microsoft.

## Installation

```bash
dotnet add package AuthStackId.AuthStack
```

> **GitHub Packages** — this package is published to GitHub Packages. Add the following to your `nuget.config`:
> ```xml
> <packageSources>
>   <add key="github" value="https://nuget.pkg.github.com/authstackid/index.json" />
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
app.MapOAuthRoutes("authstack");
```

## Configuration

All settings live under the `AuthStack` section in `appsettings.json`:

```json
{
  "AuthStack": {
    "JwtSecret":   "a-random-string-at-least-32-chars",
    "JwtIssuer":   "https://your-api.example.com",
    "FrontendUrl": "https://your-app.example.com",
    "Providers": [
      { "Id": "google",    "Type": "oauth", "ClientId": "...", "ClientSecret": "..." },
      { "Id": "github",    "Type": "oauth", "ClientId": "...", "ClientSecret": "..." },
      { "Id": "microsoft", "Type": "oidc",  "ClientId": "...", "ClientSecret": "...", "Tenant": "common" }
    ]
  }
}
```

**Required fields** — startup validation rejects missing or insecure values:

| Field | Requirement |
|-------|-------------|
| `JwtSecret` | At least 32 characters — use a cryptographically random value |
| `JwtIssuer` | Must not be empty |
| `FrontendUrl` or `BackendUrl` | At least one must be set — prevents open-redirect via a spoofed `Host` header |

**Optional fields:**

| Field | Default | Description |
|-------|---------|-------------|
| `JwtAudience` | _(empty)_ | JWT audience claim |
| `AccessTokenMinutes` | `15` | Access token lifetime |
| `SessionIdleMinutes` | `43200` | Idle (rolling) session window — each `/refresh` call extends the session by this amount. Defaults to 30 days. |
| `SessionAbsoluteMinutes` | _(unset)_ | Hard ceiling from the original sign-in. When set, the session is revoked regardless of activity once this many minutes have elapsed. Must be ≥ `SessionIdleMinutes`. |
| `RefreshCookieName` | `auth_rt` | Name of the HttpOnly refresh cookie |
| `UseAccessTokenCookie` | `false` | Issue access token as HttpOnly cookie instead of response body |
| `AccessTokenCookieName` | `auth_at` | Name of the HttpOnly access-token cookie when `UseAccessTokenCookie` is true |
| `UseHashCallback` | `false` | Use `/#/auth/callback?nonce=` for hash-routed SPAs |
| `BackendUrl` | _(empty)_ | Base URL for building the OAuth callback URI (e.g. `https://api.example.com`) |
| `FrontendUrl` | _(empty)_ | Frontend origin to redirect to after OAuth (defaults to `BackendUrl`) |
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

The prefix is prepended to every table name: `myapp-authstack-users`, `myapp-authstack-sessions`, `myapp-authstack-states`. AWS credentials are resolved via the standard SDK credential chain (instance profile, environment variables, etc.).

#### Required tables

| Table | Partition key | GSI |
|-------|---------------|-----|
| `authstack-users` | `userId` (S) | `email-index` on `email` (S) |
| `authstack-sessions` | `sessionId` (S) | `userId-index` on `userId` (S) |
| `authstack-states` | `stateToken` (S) | — |

#### TTL

Enable DynamoDB TTL on the `ttl` attribute for `authstack-sessions` and `authstack-states`. Without this, expired records accumulate and are never automatically removed.

CDK:
```ts
new Table(this, 'Sessions', {
  tableName: 'authstack-sessions',
  partitionKey: { name: 'sessionId', type: AttributeType.STRING },
  timeToLiveAttribute: 'ttl',
});

new Table(this, 'States', {
  tableName: 'authstack-states',
  partitionKey: { name: 'stateToken', type: AttributeType.STRING },
  timeToLiveAttribute: 'ttl',
});
```

AWS CLI:
```bash
aws dynamodb update-time-to-live \
  --table-name authstack-sessions \
  --time-to-live-specification "Enabled=true, AttributeName=ttl"

aws dynamodb update-time-to-live \
  --table-name authstack-states \
  --time-to-live-specification "Enabled=true, AttributeName=ttl"
```

`authstack-users` has no TTL — user records are permanent.

### Custom storage

Implement any of the store interfaces to use a different backend:

```csharp
public class PostgresUserStore : IAuthStackUserStore { ... }
public class RedisSessionStore : IAuthStackSessionStore { ... }
public class RedisStateStore : IAuthStackStateStore { ... }
```

Register them directly in DI — they take precedence over built-in implementations.

## Hooks

```csharp
public class AppAuthHooks : IAuthStackHooks
{
    public async Task<AuthStackResult> OnSignedInAsync(AuthStackUser user, string provider, bool isNew)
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
| GET | `{prefix}/oauth/login?provider=` | Redirect to OAuth provider |
| GET | `{prefix}/oauth/callback` | OAuth callback — issues nonce or redirects to registration |
| GET | `{prefix}/oauth/ext-connect?provider=&state=` | Extension flow only — initiate OAuth for a browser extension |
| GET | `{prefix}/exchange?state=` | Exchange nonce for tokens |
| POST | `{prefix}/register` | Confirm opt-in registration |
| POST | `{prefix}/refresh` | Rotate refresh session |
| POST | `{prefix}/logout` | Revoke session |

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

## User model

AuthStack stores three record types in its own namespaced tables — no collision with your schema:

| Type | Fields |
|------|--------|
| `AuthStackUser` | `UserId`, `Email`, `Name`, `CreatedAt`, `LastLoginAt` |
| `AuthStackSession` | `UserId`, `Provider`, `RefreshToken`, `ExpiresAt` |
| `AuthStackState` | transient OAuth/registration bridge, TTL-enforced |

Email is canonical — the same email authenticated via Google and GitHub resolves to the same `AuthStackUser`.

## Opt-in registration

AuthStack does not auto-create user records on first sign-in. New users go through a registration step:

1. User completes OAuth — AuthStack verifies the email
2. New user → state stored, frontend redirected to registration UI
3. User confirms their name → `POST /register` creates the user record and issues tokens
4. `OnSignedInAsync` fires with `isNew: true`

## Access token as cookie

Set `UseAccessTokenCookie: true` to issue the access token as an HttpOnly cookie instead of a response body field. The response body becomes `{ "accessTokenInCookie": true }`. Configure the frontend accordingly — there is no auto-detection.

Cookie attributes: `HttpOnly; Secure; SameSite=Lax; Path=/`.

## License

See [LICENSE](./LICENSE). Community keys (free) available at codesense.dev/authstack.
