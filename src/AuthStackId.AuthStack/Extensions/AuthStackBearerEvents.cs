using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace AuthStackId.AuthStack.Extensions;

/// <summary>The events AddAuthStackJwtBearer sets: AuthStack's cookie read and user check, then
/// each event passed to the app's own events. Wrapping the app's object rather than its delegates
/// keeps AuthStack's steps when the app's events are a subclass that overrides a method without
/// calling base.</summary>
internal sealed class AuthStackBearerEvents(JwtBearerEvents appEvents, AuthStackOptions options) : JwtBearerEvents
{
    public override Task MessageReceived(MessageReceivedContext context)
    {
        // The same order as AuthStack's own routes: a bearer header first, then the cookie.
        if (options.UseAccessTokenCookie
            && !context.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            context.Token = context.Request.Cookies[options.AccessTokenCookieName];
        return appEvents.MessageReceived(context);
    }

    public override Task TokenValidated(TokenValidatedContext context)
    {
        if (context.Principal is null || !AccessTokenValidation.NamesUser(context.Principal))
        {
            context.Fail("The access token names no user.");
            return Task.CompletedTask;
        }
        return appEvents.TokenValidated(context);
    }

    public override Task AuthenticationFailed(AuthenticationFailedContext context) =>
        appEvents.AuthenticationFailed(context);

    public override Task Challenge(JwtBearerChallengeContext context) => appEvents.Challenge(context);

    public override Task Forbidden(ForbiddenContext context) => appEvents.Forbidden(context);
}
