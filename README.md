# AuthStackId.AuthStack

Sign-in for ASP.NET Core. You list your providers in `appsettings.json`, and the backend runs the sign-in, issues the sessions and keeps the users. GitHub, Google, Microsoft, any OpenID Connect provider, magic links and passkeys.

Pair it with [`@authstackid/authstack-ui`](https://www.npmjs.com/package/@authstackid/authstack-ui) for the sign-in, callback and registration components.

## Installation

```bash
dotnet add package AuthStackId.AuthStack
```

It targets .NET 10.

## Quick start

In `appsettings.json`:

```json
{
  "AuthStack": {
    "JwtSecret": "a-random-string-of-at-least-32-characters",
    "JwtIssuer": "http://localhost:5000",
    "BackendUrl": "http://localhost:5000",
    "FrontendUrl": "http://localhost:5173",
    "Providers": {
      "github": { "Type": "oauth", "ClientId": "...", "ClientSecret": "..." }
    }
  }
}
```

In `Program.cs`:

```csharp
builder.Services.AddAuthStack(builder.Configuration)
    .AddInMemoryStores();   // forgets everything on restart: pick a real store before production

var app = builder.Build();
app.MapOAuthRoutes("authstack");
```

The [Quick start](https://authstack.id/docs/start/quick-start/) goes on to the frontend and a first sign-in.

## Documentation

The docs at [authstack.id/docs](https://authstack.id/docs/) cover the rest:

- [Backend setup](https://authstack.id/docs/backend/setup/): registration and every setting
- [Providers](https://authstack.id/docs/providers/): GitHub, Google, Microsoft, OpenID Connect and magic link
- [Passkey sign-in](https://authstack.id/docs/passkeys/sign-in/) and [managing passkeys](https://authstack.id/docs/passkeys/manage/)
- [Storage](https://authstack.id/docs/backend/storage/): in-memory, DynamoDB, EF Core, Redis, or your own
- [Hooks and the lock](https://authstack.id/docs/backend/hooks/)
- [Email](https://authstack.id/docs/backend/email/)
- [Admin area](https://authstack.id/docs/backend/admin/)
- [Endpoints](https://authstack.id/docs/backend/endpoints/)
- [Auth flow](https://authstack.id/docs/concepts/auth-flow/) and [Security](https://authstack.id/docs/concepts/security/)

## License

See [LICENSE](./LICENSE). Community keys (free) available at codesense.dev/authstack. What an app needs to know is on the docs' [License and attribution](https://authstack.id/docs/license/) page.
