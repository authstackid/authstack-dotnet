# Codesense.AuthStack

OAuth integration layer for ASP.NET Core. Pair with @codesense/authstack-ui to get ready-to-use sign-in components for web apps. Supports GitHub, Google, Microsoft, or any OIDC compliant IDP.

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
builder.Services.AddAuthStack(options =>
    {
        options.JwtSecret = builder.Configuration["AuthStack:JwtSecret"]!;
        options.RoutePrefix = "/auth";
    })
    .WithGoogle(
        builder.Configuration["AuthStack:Google:ClientId"]!,
        builder.Configuration["AuthStack:Google:ClientSecret"]!)
    .WithGitHub(
        builder.Configuration["AuthStack:GitHub:ClientId"]!,
        builder.Configuration["AuthStack:GitHub:ClientSecret"]!)
    .WithInMemory()           // swap for .WithDynamo() in production
    .WithHooks<AppAuthHooks>();

var app = builder.Build();
app.MapAuthStackEndpoints();
```

**`JwtSecret` must be at least 32 characters.** Use a cryptographically random value — the validator rejects shorter values at startup with an explicit error.

## Providers

### Built-in providers

```csharp
.WithGoogle(clientId, clientSecret)
.WithMicrosoft(clientId, clientSecret, tenant)  // tenant: "common", "organizations", or a specific tenant ID
.WithGitHub(clientId, clientSecret)
```

### Generic OIDC

Any OIDC-compliant IdP — Okta, Keycloak, FusionAuth, etc.:

```csharp
.WithOidc("okta", clientId, clientSecret, issuer)
.WithOidc("keycloak", clientId, clientSecret, issuer)
```

The first argument becomes the provider name used in login URLs (`?provider=okta`) and in hook callbacks.

## Storage

### In-memory (development and testing)

```csharp
.WithInMemory()
```

State is not persisted across restarts. Not suitable for production.

### DynamoDB (production)

```csharp
.WithDynamo(tablePrefix: "myapp")
```

Creates three tables: `{prefix}_identities`, `{prefix}_sessions`, `{prefix}_states`. AWS credentials are resolved via the standard SDK credential chain (instance profile, environment variables, etc.).

### Custom storage

Implement any of the store interfaces to use a different backend:

```csharp
public class PostgresIdentityStore : IAuthStackIdentityStore { ... }
public class RedisSessionStore : IAuthStackSessionStore { ... }
public class RedisStateStore : IAuthStackStateStore { ... }
```

Register them directly in DI — they take precedence over built-in implementations.

## Hooks

Implement `IAuthStackHooks` to run logic after sign-in and sign-out:

```csharp
public class AppAuthHooks : IAuthStackHooks
{
    public async Task<AuthStackResult> OnSignedInAsync(
        AuthStackIdentity identity, string provider, bool isNew)
    {
        if (isNew)
        {
            // provision app-specific records for new users
        }

        return AuthStackResult.Redirect("/dashboard");
        // or: return AuthStackResult.Default() to use the component's redirect attribute
    }

    public Task OnSignedOutAsync(string identityId, string provider)
    {
        // clean up app-specific session state
        return Task.CompletedTask;
    }
}
```

`AuthStackResult.Redirect(url)` sets `redirectUrl` in the token response — `authstack-ui` follows it automatically.

The `isNew` flag is `true` on first sign-in after registration, letting you provision app records without coupling that logic to AuthStack internals.

## Endpoints

All endpoints are mounted under the configured `RoutePrefix`.

| Method | Path | Description |
|--------|------|-------------|
| GET | `{prefix}/oauth/login?provider=` | Redirect to OAuth provider |
| GET | `{prefix}/oauth/callback` | OAuth callback — issues tokens or redirects to registration |
| GET | `{prefix}/exchange?state=` | Exchange nonce for tokens |
| POST | `{prefix}/register` | Confirm opt-in registration |
| POST | `{prefix}/refresh` | Rotate refresh token |
| POST | `{prefix}/logout` | Revoke session |

### Exchange response

`/exchange` returns a `status` field indicating the outcome:

| Status | Meaning |
|--------|---------|
| `ok` | Authenticated — tokens included |
| `registration_required` | New user — redirect to registration UI |
| `pending` | OAuth not yet complete — poll again |

### Error shape

All endpoints return a consistent error body:

```json
{ "error": "token_expired", "message": "The token has expired." }
```

Error codes: `token_expired`, `token_invalid`, `token_already_used`, `session_revoked`, `registration_pending`, `rate_limited`.

## Identity model

AuthStack stores three record types in its own namespaced tables — no collision with your schema:

| Type | Fields |
|------|--------|
| `AuthStackIdentity` | `IdentityId`, `Email`, `CreatedAt`, `LastLoginAt` |
| `AuthStackSession` | `IdentityId`, `Provider`, `CreatedAt`, `Ttl` |
| `AuthStackState` | transient OAuth/registration bridge, TTL-enforced |

Email is canonical — the same email authenticated via Google and GitHub resolves to the same `AuthStackIdentity`.

## Opt-in registration

AuthStack does not auto-create identity records on first sign-in. New users are redirected to a registration step:

1. User completes OAuth — AuthStack verifies the email
2. New user → state stored, frontend redirected to registration UI
3. User confirms → `POST /register` creates the identity and issues tokens
4. `OnSignedInAsync` fires with `isNew: true`

## Refresh token cookies

To issue the refresh token as an HttpOnly cookie instead of a response body field:

```csharp
builder.Services.AddAuthStack(options =>
{
    options.UseRefreshCookies = true;
    // ...
})
```

Cookie attributes set by AuthStack: `HttpOnly; Secure; SameSite=Lax; Path={prefix}/refresh`. The frontend must be configured with `cookieRefresh: true` to match.

## Attribution header

Every auth endpoint response includes:

```
X-AuthStack: unregistered | ok | expired
```

`ok` confirms a valid license key is active. `unregistered` and `expired` trigger attribution UI in `authstack-ui` components. The `Access-Control-Expose-Headers` header is set automatically so browser clients can read it.

## License

See [LICENSE](./LICENSE). Community keys (free) available at codesense.dev/authstack.
