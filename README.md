# AuthStackId.AuthStack

OAuth integration layer for ASP.NET Core. Pair with @authstackid/authstack-ui to get ready-to-use sign-in components for web apps. Supports GitHub, Google, Microsoft, magic links and passkeys.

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
    "Providers": {
      "google":    { "Type": "oauth", "ClientId": "...", "ClientSecret": "..." },
      "github":    { "Type": "oauth", "ClientId": "...", "ClientSecret": "..." },
      "microsoft": {
        "Type": "oidc", "ClientId": "...", "ClientSecret": "...",
        "Tenant": "common",
        "EmailTrust": ["DomainOwnerVerified", "TenantRestricted"]
      }
    }
  }
}
```

`Providers` is keyed by provider id, so a flat secret key stays stable regardless of ordering: `AuthStack:Providers:google:ClientSecret` never shifts index.

**Required fields** — startup validation rejects missing or insecure values:

| Field | Requirement |
|-------|-------------|
| `JwtSecret` | At least 32 characters — use a cryptographically random value |
| `JwtIssuer` | Must not be empty |
| `FrontendUrl` or `BackendUrl` | At least one must be set — prevents open-redirect via a spoofed `Host` header |
| `Providers:microsoft:Tenant` | Must be stated when Microsoft is configured — an omitted value resolves to `common`, which admits every Entra tenant |
| `Providers:microsoft:EmailTrust` | Must be stated when Microsoft is configured — see [Email verification](#email-verification) |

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

## Email verification

The email address is the identity in AuthStack — the same address arriving from Google and from GitHub resolves to one user, with no linking flow. That only holds if the address is proven, so **a provider returns a verified email or it throws.** There is no third outcome: `AuthStackUserInfo` cannot be constructed without stating how the address was proven, so a new provider cannot be written that skips the question.

| Basis | How the address was proven |
|-------|----------------------------|
| `VerifiedClaim` | `email_verified: true` in a validated `id_token` |
| `DomainOwnerVerified` | Microsoft's `xms_edov` claim — the tenant provably owns the address's domain |
| `VerifiedByApi` | Confirmed out of band through the provider's own API (GitHub `/user/emails`, primary and verified) |
| `TenantRestricted` | Sign-in is restricted to an audience someone trusted guarantees: Microsoft's consumer tenant, or one named Entra tenant |

`EmailTrust` on a provider entry names which of these that deployment accepts. Each provider defaults to the strictest basis it can produce, so it only needs setting where you want something narrower:

| Provider | Can produce | Default |
|----------|-------------|---------|
| `google` | `VerifiedClaim` | `["VerifiedClaim"]` |
| `github` | `VerifiedByApi` | `["VerifiedByApi"]` |
| Generic OIDC | `VerifiedClaim` | `["VerifiedClaim"]` |
| `microsoft` | `DomainOwnerVerified`, `TenantRestricted` | **none — must be stated** |

Microsoft is the exception because it sends no `email_verified` claim for any account, and the safe choice depends on which population you intend to serve. `["DomainOwnerVerified", "TenantRestricted"]` with `Tenant: "common"` serves personal and organizational accounts from one entry, resolving per token. `["TenantRestricted"]` with `Tenant: "consumers"` serves personal accounts only.

`DomainOwnerVerified` requires **both** the `email` and `xms_edov` optional claims on the app registration (Token configuration → optional claims → ID) — Entra does not send `xms_edov` without `email`. Until both are added, organizational accounts are refused, which is the intended behaviour: the `email` claim on its own proves nothing, because a tenant administrator can set it to an address the tenant does not own.

Startup validation refuses to boot on a policy that cannot work — a basis the provider cannot produce, an empty set, Microsoft without `EmailTrust` or without `Tenant`, or `TenantRestricted` under `Tenant: "organizations"`, which excludes the consumer tenant and names no single tenant. A misconfigured identity provider is not a degraded feature.

When verification fails, the callback answers `400` with `{ "error": "email_unverified" }` and creates no user and no session. The message is safe to display and never names which check failed. It is terminal for that provider — offer the others rather than a retry.

## Passkeys

Passkeys (WebAuthn) are a sign-in method next to the OAuth providers and magic link, in this package. Add a `passkey` entry:

```json
"Providers": {
  "passkey": { "RelyingPartyId": "example.com", "RelyingPartyName": "Example" }
}
```

| Field | Default | Description |
|-------|---------|-------------|
| `RelyingPartyId` | _(required)_ | The domain passkeys are bound to: the page's host, or a parent of it. Changing it later strands every passkey already registered |
| `RelyingPartyName` | _(required)_ | The name the browser shows in its passkey prompt |
| `Origins` | `FrontendUrl`, else `BackendUrl` | The origins (`scheme://host[:port]`) the ceremonies may run on. Each must be on `RelyingPartyId` |
| `ChallengeTtlMinutes` | `5` | How long a register or sign-in challenge stays valid |
| `EnablePrf` | `false` | Asks the passkey for its WebAuthn PRF output at sign-up and sign-in, for an app that opens a key it keeps on the device with it. The output stays in the browser |

Passkeys are discoverable and always ask for user verification (a biometric or PIN). Keys are ES256 or RS256, and AuthStack asks for attestation `none`.

**PRF output.** With `EnablePrf`, register/begin and login/begin carry the WebAuthn PRF extension with one salt for the whole app, the SHA-256 of `authstack-prf-v1:` followed by the `RelyingPartyId`, so a passkey gives the same output at every sign-in. `@authstackid/authstack-ui` hands the output to the app's `onPrfOutput` and sends none of it back: the backend never sees it, stores nothing of it, and verifies the ceremony as before. A browser or authenticator without PRF signs in as usual. With `EnablePrf` off, no extension is asked for.

**Sign-up proves the email.** A new user types their email and gets a 6-digit code: single-use, valid for 10 minutes, void after 5 wrong tries, and at most 3 codes per address per 10 minutes. The code proves the address the way a magic link does, so if the address already has an account the passkey is added to it. The code is sent through the magic-link email settings (`Providers:magic-link`), and its email can be replaced by registering your own `IPasskeyCodeEmailTemplate`. Without magic-link settings there is no sign-up by email: passkeys can only be added by a user who is already signed in.

**Adding a passkey while signed in.** A user signed in any other way can add a passkey: register/begin with no email reads the user from AuthStack's access token (the bearer header, or its cookie in cookie mode). From then on they can sign in either way to the same account.

**Sign-in** takes no identifier. The browser offers whichever passkeys it holds for the site, so no response reveals whether an email has an account. A passkey's signature counter must keep rising when it keeps one; one that doesn't is refused and recorded in the user's audit history as `passkey_counter_rejected`. Synced passkeys report 0 throughout, which is accepted.

Sessions are the same as every other method's, with `Provider = "passkey"`.

**Managing passkeys.** A signed-in user can list their passkeys (`GET {prefix}/passkey/devices`: name, created, last used), rename one (`PATCH {prefix}/passkey/devices/{credentialId}`, a name of 1 to 64 characters) and remove one (`DELETE`). Another user's passkey answers like a missing one (`404 passkey_not_found`). Removing a passkey is how a lost or stolen device loses access: it can't sign in again, and the sessions that passkey signed in are deleted, also after they have rotated. The user's other sessions stay. A phone's passkey used by QR code to sign in on another machine counts as the phone's, so removing it signs that machine out too. Each removal is recorded in the user's audit history as `passkey_removed`.

A passkey session records the credential in `AuthStackSession.CredentialId`, carried through every rotation. `/refresh` refuses a session whose passkey no longer exists.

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
| `authstack-passkey-credentials` | `credentialId` (S) | `userId-index` on `userId` (S) |
| `authstack-passkey-challenges` | `challengeId` (S) | — |
| `authstack-passkey-email-codes` | `email` (S) | — |

The three passkey tables are needed only when passkeys are configured. Enable TTL on `ttl` for the challenges and email-codes tables, as for sessions and states below.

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

A session store keeps the optional `credentialId` that `CreateAsync` receives for a passkey session, on rotated tombstones too, and implements `DeleteAllForCredentialAsync(userId, credentialId)`, which deletes the sessions and tombstones that passkey signed in. A credential store implements `RenameAsync` and `DeleteAsync`. With the EF Core stores, add a nullable `CredentialId` column (up to 450 characters) to the sessions table.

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
| POST | `{prefix}/passkey/register/code` | Passkeys and magic-link email only — email a 6-digit code |
| POST | `{prefix}/passkey/register/begin` | Passkeys only — registration options, for an email with its code or for the signed-in user |
| POST | `{prefix}/passkey/register/complete` | Passkeys only — verify and store the passkey; a sign-up by code also signs in |
| POST | `{prefix}/passkey/login/begin` | Passkeys only — sign-in options |
| POST | `{prefix}/passkey/login/complete` | Passkeys only — verify the assertion and sign in |
| GET | `{prefix}/passkey/devices` | Passkeys only — the signed-in user's passkeys |
| PATCH | `{prefix}/passkey/devices/{credentialId}` | Passkeys only — rename one |
| DELETE | `{prefix}/passkey/devices/{credentialId}` | Passkeys only — remove one, and the sessions it signed in |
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
| `AuthStackUser` | `UserId`, `Email`, `Name`, `CreatedAt`, `LastLoginAt`, `Identities` |
| `AuthStackSession` | `UserId`, `Provider`, `RefreshToken`, `ExpiresAt` |
| `AuthStackState` | transient OAuth/registration bridge, TTL-enforced |

Email is canonical — the same email authenticated via Google and GitHub resolves to the same `AuthStackUser`. See [Email verification](#email-verification) for what makes that safe.

`Identities` maps each provider to the stable user id it signed in with (`{ "google": { "subject": …, "firstSeenAt": …, "lastSeenAt": … } }`). It is never the lookup key — lookup is always by email — and exists as evidence: when the same verified address arrives with a different provider identity than last time, that is logged. It cannot distinguish a recycled address from a user who deleted and recreated their account at that provider, so it is detection, not prevention, and only from the second sign-in with a given provider onward.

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
