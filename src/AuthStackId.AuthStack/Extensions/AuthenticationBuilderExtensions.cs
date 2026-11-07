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
    /// <c>email</c>, <c>name</c>. Call AddAuthStack first. The app's own JwtBearerOptions.Events,
    /// set with services.Configure&lt;JwtBearerOptions&gt;(scheme, …), handlers and subclasses alike,
    /// run after AuthStack's cookie read and user check rather than replacing them. An EventsType
    /// takes the place of Events, so it would replace them.</summary>
    /// <param name="builder">The builder AddAuthentication returned.</param>
    /// <param name="authenticationScheme">The scheme's name; JwtBearerDefaults.AuthenticationScheme
    /// by default.</param>
    /// <returns>The builder, for chaining.</returns>
    public static AuthenticationBuilder AddAuthStackJwtBearer(
        this AuthenticationBuilder builder,
        string authenticationScheme = JwtBearerDefaults.AuthenticationScheme)
    {
        ArgumentNullException.ThrowIfNull(builder);

        var bearerOptions = builder.Services.AddOptions<JwtBearerOptions>(authenticationScheme);
        bearerOptions.Configure<IOptions<AuthStackOptions>>((bearer, authStack) => ConfigureValidation(bearer, authStack.Value));
        // A post-configure runs after every Configure, the app's included, so it finds the events
        // the app set and wraps them rather than being replaced by them.
        bearerOptions.PostConfigure<IOptions<AuthStackOptions>>((bearer, authStack) => ChainEvents(bearer, authStack.Value));
        return builder.AddJwtBearer(authenticationScheme);
    }

    private static void ConfigureValidation(JwtBearerOptions bearer, AuthStackOptions options)
    {
        // Off so "sub", "email" and "name" keep their names rather than ASP.NET's long claim URIs,
        // as on the principal AuthStack builds for its own routes.
        bearer.MapInboundClaims = false;
        bearer.TokenValidationParameters = AccessTokenValidation.Parameters(options);
    }

    private static void ChainEvents(JwtBearerOptions bearer, AuthStackOptions options) =>
        bearer.Events = new AuthStackBearerEvents(bearer.Events ?? new JwtBearerEvents(), options);
}
