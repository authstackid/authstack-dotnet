using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Extensions;

public static class AuthenticationBuilderExtensions
{
    /// <summary>Adds JWT bearer authentication that accepts AuthStack's access tokens on the app's
    /// own routes, checked exactly as AuthStack checks them on its own: the key, issuer and
    /// audience from the AuthStack settings, the access-token type and the user id claim. Other
    /// tokens signed with the same secret, such as the short-lived state token of a sign-in, are
    /// refused. With UseAccessTokenCookie the token is read from its cookie when the request
    /// carries no bearer header. Claims keep the names AuthStack gives them: <c>sub</c>,
    /// <c>email</c>, <c>name</c>. Call AddAuthStack first.</summary>
    /// <param name="builder">The builder AddAuthentication returned.</param>
    /// <param name="authenticationScheme">The scheme's name; JwtBearerDefaults.AuthenticationScheme
    /// by default.</param>
    /// <returns>The builder, for chaining.</returns>
    public static AuthenticationBuilder AddAuthStackJwtBearer(
        this AuthenticationBuilder builder,
        string authenticationScheme = JwtBearerDefaults.AuthenticationScheme)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services
            .AddOptions<JwtBearerOptions>(authenticationScheme)
            .Configure<IOptions<AuthStackOptions>>((bearer, authStack) => Configure(bearer, authStack.Value));
        return builder.AddJwtBearer(authenticationScheme);
    }

    private static void Configure(JwtBearerOptions bearer, AuthStackOptions options)
    {
        // Off so "sub", "email" and "name" keep their names rather than ASP.NET's long claim URIs,
        // as on the principal AuthStack builds for its own routes.
        bearer.MapInboundClaims = false;
        bearer.TokenValidationParameters = AccessTokenValidation.Parameters(options);
        bearer.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                // The same order as AuthStack's own routes: a bearer header first, then the cookie.
                if (options.UseAccessTokenCookie
                    && !context.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                    context.Token = context.Request.Cookies[options.AccessTokenCookieName];
                return Task.CompletedTask;
            },
            OnTokenValidated = context =>
            {
                if (context.Principal is null || !AccessTokenValidation.NamesUser(context.Principal))
                    context.Fail("The access token names no user.");
                return Task.CompletedTask;
            },
        };
    }
}
