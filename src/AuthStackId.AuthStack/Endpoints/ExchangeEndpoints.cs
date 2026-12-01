using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers.Oidc;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RegisterRequest = AuthStackId.AuthStack.Models.RegisterRequest;
using static AuthStackId.AuthStack.Endpoints.AuthCookies;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Where a redirect-based sign-in ends: <c>/exchange</c> redeems the nonce for tokens, or
/// for a new person the details of the registration, and <c>/register</c> confirms it.</summary>
internal static class ExchangeEndpoints
{
    // group is the RouteGroupBuilder already scoped to the authstack prefix.
    internal static void MapExchangeRoutes(RouteGroupBuilder group, string prefix)
    {
        // POST /exchange { "state": "<nonce>", "verifier": "<PKCE verifier>" }
        // Always registered: the web flow redeems its nonce here, and an extension redeems its own
        // with the PKCE verifier it started the sign-in with. Both are in the body: a query string
        // is written to the request log of any host that logs requests.
        group.MapPost("exchange", async (
            JsonBody<ExchangeRequest> json,
            IAuthStackStateStore authStates,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (json.Failed)
                return json.Error;
            var state = json.Value.State;
            var verifier = json.Value.Verifier;
            if (string.IsNullOrEmpty(state))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError, "state is required.");

            // A completed sign-in hands over tokens once, so it is taken before anything is issued, in
            // one atomic step: of two requests with the same nonce, only the one that removes it gets
            // the sign-in, and the other is answered as for a nonce already redeemed. An extension's
            // sign-in is a kind of its own, stored under a key derived from its nonce and its challenge
            // (ExtensionExchange), and only a verifier reaches it: without one, even that key named as
            // the state is no sign-in, and with a wrong one the key doesn't exist. Either way the caller
            // gets what an unknown state gets, and the sign-in stays for the extension.
            var completed = string.IsNullOrEmpty(verifier)
                ? await authStates.TakeSignInAsync(state)
                : await authStates.TakeExtensionSignInAsync(ExtensionExchange.StoreKey(state, PkceHelper.ChallengeOf(verifier)));

            if (completed is null)
            {
                // A pending registration is kept under a key derived from the state and the secret in
                // the browser's registration cookie (RegistrationBinding). Another browser has no such
                // cookie, so for it the registration isn't there, and the state it holds is no use. An
                // extension never registers: the callback signs it up.
                if (!string.IsNullOrEmpty(verifier)
                    || context.Request.Cookies[options.Value.RegistrationCookieName] is not { Length: > 0 } binding)
                    return StateNotFound();

                var registrationKey = RegistrationBinding.StoreKey(state, binding);
                if (await authStates.GetRegistrationAsync(registrationKey) is not { } registration)
                    return StateNotFound();

                // A new user has authenticated but not yet confirmed their account. Email+displayName
                // are only returned once (first call) to limit the exposure window; subsequent calls
                // return the status flag only — the client already has the PII. The first answer
                // carries the person's email and name, as the completed sign-in's carries a token:
                // neither belongs in a browser or proxy cache.
                context.Response.Headers.CacheControl = "no-store";
                if (registration.IsEmailRevealed)
                    return ContractResults.Ok(new { status = "registration_required" });
                await authStates.MarkEmailRevealedAsync(registrationKey);
                return ContractResults.Ok(new
                {
                    status = "registration_required",
                    email = registration.Identity.Email,
                    name = registration.Identity.Name,
                });
            }

            // The sign-in was made some time ago, between the callback and now. The user may have
            // been locked since, or the session ended (a lock does that, as does signing out
            // everywhere), and then it gets no token. The answer is the one for a nonce that is no
            // use: there is nothing here to tell a caller which, and the nonce is spent either way.
            var session = await sessions.GetAsync(completed.SessionId);
            if (session is null)
            {
                logger.LogInformation("[exchange] refused reason=session_gone UserId={UserId}", completed.UserId);
                return StateNotFound();
            }

            var admission = await SessionAdmission.CheckAsync(
                session, options.Value, sessions, users, context.RequestServices.GetService<IAuthStackCredentialStore>(), logger, "exchange");
            if (admission.User is not { } user)
                return StateNotFound();

            return TokenResponse.For(
                context, options.Value, auth, user, completed.SessionId, prefix, status: "ok", redirectUrl: completed.RedirectUrl);
        });

        // POST /register — confirm opt-in registration after a new user verifies via OAuth
        group.MapPost("register", async (
            JsonBody<RegisterRequest> json,
            IAuthStackStateStore authStates,
            SignInService signIn,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (json.Failed)
                return json.Error;
            var body = json.Value;
            if (string.IsNullOrWhiteSpace(body.State))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.TokenInvalid, "state is required.");

            if (string.IsNullOrWhiteSpace(body.Name))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError, "name is required.");

            if (body.Name.Trim().Length > AuthStackLimits.NameLength)
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError,
                    $"name must be at most {AuthStackLimits.NameLength} characters.");

            // The state is spent by the one request that takes it, before anything is made: two
            // confirmations of one state, such as a double click, make one sign-in and not two. It
            // stays spent when the sign-in is then refused, as a nonce does at /exchange.
            // Only the browser that signed in names the registration: the key is derived from the
            // state and the secret in its registration cookie (RegistrationBinding). The cookie goes
            // with the state, spent or refused.
            var binding = context.Request.Cookies[options.Value.RegistrationCookieName];
            var registration = string.IsNullOrEmpty(binding)
                ? null
                : await authStates.TakeRegistrationAsync(RegistrationBinding.StoreKey(body.State, binding));
            if (registration is null)
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.TokenInvalid,
                    "Registration state not found or expired.");
            DeleteRegistrationCookie(context, options.Value, prefix);

            // The address may have gained an account since the callback, made elsewhere: the person signs
            // in to it, unless it is locked. One made between that lookup and the create is a conflict,
            // and the person starts again.
            var lookup = await signIn.FindOrCreateAsync(
                registration.Identity.Email, registration.Provider, registration.Identity.Subject,
                new NewAccount(body.Name.Trim(), JoinIfMadeMeanwhile: false));
            if (lookup.Account is not { } account)
                return lookup.Refusal == SignInRefusal.UserLocked
                    ? ContractResults.Error(
                        StatusCodes.Status403Forbidden, AuthStackErrorCodes.UserLocked, "This account has been locked.")
                    : ContractResults.Error(
                        StatusCodes.Status409Conflict, AuthStackErrorCodes.RegistrationConflict,
                        "An account with this email already exists.");

            var signedIn = await signIn.SignInAsync(account, AuthStackSite.For(context, options.Value, logger));
            return TokenResponse.For(
                context, options.Value, auth, signedIn.User, signedIn.SessionId, prefix, redirectUrl: signedIn.RedirectUrl);
        });
    }

    /// <summary>The answer to an /exchange that has nothing to hand over: the state is unknown,
    /// expired, not a completed sign-in, or an extension's without its verifier. One answer for all,
    /// so a caller learns nothing about which.</summary>
    private static IResult StateNotFound() =>
        ContractResults.Error(
            StatusCodes.Status404NotFound, AuthStackErrorCodes.TokenInvalid, "State token not found or expired.");
}
