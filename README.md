# AuthStack for ASP.NET Core

The backend of [AuthStack](https://github.com/authstackid/authstack), a library for sign-in integration. It runs the
sign-in with GitHub, Google, Microsoft, OpenID Connect providers, SAML 2.0 identity providers such as Okta and
Entra ID, magic links and passkeys, issues the sessions, keeps the users, and calls your hooks with each event: a
sign-in, a sign-out, a lock or an unlock.

It runs in your app, and keeps users and sessions in the store you choose: DynamoDB, EF Core, Redis, in memory for
testing, or your own. The browser side is [AuthStack Web Components](https://github.com/authstackid/authstack-ui),
whose elements call the endpoints this package mounts.

## Installation

```bash
dotnet add package AuthStackId.AuthStack
```

It targets .NET 10. Every store is in the package; for EF Core you add the database provider you use.

## Configuration

The settings go in `appsettings.json`, under `AuthStack`:

```json
{
  "AuthStack": {
    "JwtSecret": "…",
    "JwtIssuer": "https://api.example.com",
    "BackendUrl": "https://api.example.com",
    "FrontendUrl": "https://app.example.com",
    "Providers": {
      "github": { "Type": "oauth", "ClientId": "…", "ClientSecret": "…" }
    }
  }
}
```

`JwtSecret` is a long random secret of your own, at least 32 characters, such as `openssl rand -base64 32`.
`BackendUrl` is this app's origin: the callback address you register with each provider is
`{BackendUrl}/authstack/oauth/callback`. `FrontendUrl` is where the web components run, and it is also the CORS
allowed origin, so it must match the browser's origin exactly: scheme, host and port. When set, both are absolute
`http` or `https` URLs with no query or fragment, `BackendUrl` with no path either, and the app refuses to start with
anything else. To serve the routes under a path, put it in the prefix: `MapOAuthRoutes("api/authstack")`. A trailing
slash is trimmed; your own CORS policy reads `FrontendUrl` as written, so trim it there too. An app that signs in on
several sites with this one backend, each forwarding `/authstack` to it, lists them in `Sites` instead, each with its
own `BackendUrl` and `FrontendUrl`; each request is on the site whose `BackendUrl` is the address the browser used,
and each site's callback is registered with each provider. `FrontendCallbackPath`,
`/auth/callback` by default, is the frontend route every sign-in ends on. `LicenseKey` is the license key from the
portal: with a valid one the `X-AuthStack` header says `ok` and the sign-in component drops its credit. A missing,
invalid or expired key is a warning in the log, never a failure.

Each provider is an entry under `Providers`, keyed by the id the frontend's
`signInItems` use. `google`, `github` and `microsoft` are known by their id;
any other id is an OpenID Connect provider with `Type` `oidc` and a
`MetadataAddress`, or a SAML identity provider with `Type` `saml`, an
`SpEntityId`, the IdP's `MetadataUrl` and the `EmailDomains` it may sign in.
An entry with a client id and secret that none of these serves stops the app
at startup, unless the app registers an `IAuthStackOAuthProvider` under its
id. `magic-link` takes an email sender, and `passkey` a `RelyingPartyId`, in
place of a client id and secret. A person adds a passkey once signed in
another way, so `passkey` needs `magic-link` or an OAuth, OpenID Connect or
SAML provider beside it, and the app refuses to start without one.

## Use

Register a store, your hooks and the routes:

```csharp
using AuthStackId.AuthStack.Endpoints;    // MapOAuthRoutes
using AuthStackId.AuthStack.Extensions;   // AddAuthStack and the calls on it

builder.Services
    .AddAuthStack(builder.Configuration)   // reads the AuthStack section
    .AddDynamoStores(o => o.TablePrefix = "myapp-")
    .WithHooks<AppAuthHooks>();

var app = builder.Build();
app.MapOAuthRoutes("authstack");   // mounts /authstack/*
```

A store is required. `AddInMemoryStores()` keeps everything in the process, for development and tests;
`AddDynamoStores` and `AddAllStoresEfCore` keep everything in a database; `AddEphemeralStoresRedis` keeps the
short-lived state beside `AddUserStoreEfCore`.

`IAuthStackHooks` has one method for each event:

```csharp
using AuthStackId.AuthStack.Hooks;    // IAuthStackHooks
using AuthStackId.AuthStack.Models;   // AuthStackUser, AuthStackResult

public sealed class AppAuthHooks : IAuthStackHooks
{
    public Task<AuthStackResult> OnSignedInAsync(AuthStackUser user, string provider, bool isNew)
    {
        if (isNew)
        {
            // user.UserId is the stable id for this person: create your app's own record for them here.
        }

        // AuthStackResult.Redirect("/onboarding") sends the person to a route of your choice instead.
        return Task.FromResult(AuthStackResult.Default());
    }

    public Task OnSignedOutAsync(string userId, string provider) => Task.CompletedTask;
    public Task OnUserLockedAsync(string userId, string lockedBy, string? reason) => Task.CompletedTask;
    public Task OnUserUnlockedAsync(string userId, string unlockedBy) => Task.CompletedTask;
}
```

### Your own routes

Your routes check the access token with the scheme AuthStack sets up. It takes the key, the issuer and the
audience from the `AuthStack` settings, and accepts only an access token AuthStack issued:

```csharp
using System.Security.Claims;
using AuthStackId.AuthStack.Extensions;   // AddAuthStackJwtBearer

builder.Services.AddAuthentication().AddAuthStackJwtBearer();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
```

The claims are `sub`, `email` and `name`. `sub` is the user's id in AuthStack, and the key to your own records; the
other two are for display, not for deciding what the user may do.

### The lock

A user is locked by `IAuthStackUserAdmin` from your own code, or from the
admin area below. A locked user is refused at every sign-in and refresh,
and their sessions are deleted. The admin area refuses a locked admin from
their next call. `app.UseAuthStackLockGate()` refuses a locked user on your
own routes as well, even while an access token issued before the lock is
still valid.

## Admin area

An opt-in page for your staff at `/authstack/admin`, served by the same `MapOAuthRoutes("authstack")`: the
sign-up and sign-in counts, the users, one user's providers, sessions and lock state, with Revoke and Lock, and this
app's providers and settings with a fingerprint of each client secret, never the secret.

```csharp
using AuthStackId.AuthStack.Extensions;   // AddAuthStack and the calls on it

builder.Services
    .AddAuthStack(builder.Configuration)
    .AddDynamoStores(o => o.TablePrefix = "myapp-")
    .AddAdmin(admin => admin.AllowAccess(context => ValueTask.FromResult(IsStaff(context.User))));   // required: who may open it
```

`AllowAccess` is the gate you supply, and runs on every call the page
makes, after a locked user is refused. Never "any signed-in user": the
page lists every user.

## Docs

[authstack.id/docs](https://authstack.id/docs/)

---

Licensed under the AuthStack License. See [LICENSE](https://github.com/authstackid/authstack-dotnet/blob/main/LICENSE) for full terms.
