using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Http;
using static AuthStackId.AuthStack.Endpoints.AuthCookies;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>How a provider's callback ends a browser sign-in once the provider has named the person:
/// the OAuth callback's web flow and the SAML callback both end here.</summary>
internal static class WebSignIn
{
    /// <summary>Signs a returning person in, or keeps a new person's identity for registration, and sends
    /// the browser to the frontend callback route with a nonce, never with tokens.</summary>
    /// <remarks>
    /// A returning person's sign-in is kept under the nonce for <c>/exchange</c>. A new person confirms at
    /// <c>/register</c> first, so no account is made here: the identity is kept under a key only this
    /// browser can derive, from the nonce and a secret in its own cookie, since the nonce goes to the
    /// frontend in a URL, which can leak (<see cref="RegistrationBinding"/>). A locked account is refused.
    /// </remarks>
    /// <param name="identity">Who the provider named, the address checked against the provider's policy
    /// and the name already clamped.</param>
    /// <param name="providerId">The provider id as the provider spells it.</param>
    internal static async Task<IResult> FinishAsync(
        AuthStackUserInfo identity,
        string providerId,
        SignInService signIn,
        IAuthService auth,
        IAuthStackStateStore states,
        AuthStackOptions options,
        AuthStackSite site,
        HttpContext context,
        string prefix)
    {
        var nonce = auth.CreateRefreshToken();
        var found = await signIn.FindOrCreateAsync(identity.Email, providerId, identity.Subject, newAccount: null);

        if (found.Account is { } account)
        {
            var signedIn = await signIn.SignInAsync(account, site);
            await states.SaveSignInAsync(
                nonce, new CompletedSignIn(signedIn.User.UserId, signedIn.SessionId, signedIn.RedirectUrl));
        }
        else if (found.Refusal == SignInRefusal.UserLocked)
            return Results.Redirect(FrontendCallback.Failure(options, site, AuthStackErrorCodes.UserLocked, providerId));
        else
        {
            // The whole AuthStackUserInfo travels, so the basis and subject reach the user record rather
            // than being lost between here and /register.
            var binding = auth.CreateRefreshToken();
            await states.SaveRegistrationAsync(
                RegistrationBinding.StoreKey(nonce, binding), new PendingRegistration(providerId, identity));
            AppendRegistrationCookie(context, options, binding, prefix);
        }

        // The nonce is a secret, so this redirect is one that logs nothing.
        return new SecretRedirect(FrontendCallback.Success(options, site, nonce));
    }
}
