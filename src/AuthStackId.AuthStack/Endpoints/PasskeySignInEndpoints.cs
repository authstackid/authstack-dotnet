using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Fido2NetLib;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Base64Url = System.Buffers.Text.Base64Url;
using static AuthStackId.AuthStack.Endpoints.PasskeyEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Passkey sign-in: a challenge any of the browser's passkeys for the site can answer, and
/// the check of the assertion against the stored public key.</summary>
internal static class PasskeySignInEndpoints
{
    // The actor recorded on an audit entry nobody triggered on purpose.
    private const string SystemActor = "authstack";

    // passkey is the RouteGroupBuilder already scoped to {prefix}/passkey.
    internal static void MapSignInRoutes(RouteGroupBuilder passkey, string prefix)
    {
        // POST /passkey/login/begin — a sign-in challenge. Takes no identifier and returns no
        // credential IDs: allowCredentials stays empty, so the browser offers whichever passkeys it
        // holds for this site, and the answer is the same for everyone.
        passkey.MapPost("login/begin", async (
            IAuthStackChallengeStore challenges,
            Fido2Configuration fido2Config,
            IOptions<PasskeyOptions> passkeyOptions) =>
        {
            var challenge = await CreateChallengeAsync(challenges, passkeyOptions.Value, userId: null);
            var signInOptions = SignInOptions(fido2Config, passkeyOptions.Value, challenge);
            return ContractResults.Ok(new { challengeId = challenge.ChallengeId, options = ToJsonElement(signInOptions.ToJson()) });
        });

        // POST /passkey/login/complete — verifies the assertion against the stored public key and
        // signs the user in.
        passkey.MapPost("login/complete", async (
            JsonBody<PasskeyLoginCompleteRequest> json,
            IFido2 fido2,
            Fido2Configuration fido2Config,
            IAuthStackChallengeStore challenges,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            SignInService signIn,
            IAuthStackAuditStore audit,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (json.Failed)
                return json.Error;
            var body = json.Value;
            var challenge = string.IsNullOrEmpty(body.ChallengeId) ? null : await challenges.ConsumeAsync(body.ChallengeId);
            if (challenge is null || challenge.UserId is not null)
                return ChallengeInvalid();

            if (body.Credential?.RawId is not { Length: > 0 } rawId)
                return PasskeyInvalid();

            var credential = await credentials.GetAsync(Base64Url.EncodeToString(rawId));
            var user = credential is null ? null : await users.GetAsync(credential.UserId);
            if (credential is null || user is null)
                return Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.PasskeyUnknown,
                    "This passkey isn't registered here.");
            if (signIn.ForUser(user, ProviderName).Account is not { } account)
                return Locked();

            VerifyAssertionResult result;
            try
            {
                result = await fido2.MakeAssertionAsync(new MakeAssertionParams
                {
                    AssertionResponse = body.Credential,
                    OriginalOptions = SignInOptions(fido2Config, passkeyOptions.Value, challenge),
                    StoredPublicKey = Base64Url.DecodeFromChars(credential.PublicKey),
                    StoredSignatureCounter = (uint)credential.SignCount,
                    // The user handle is the user ID the passkey was registered with: it must name
                    // the account the credential belongs to.
                    IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(
                        args.UserHandle is not null
                        && args.UserHandle.AsSpan().SequenceEqual(UserHandle(credential.UserId))),
                }, context.RequestAborted);
            }
            catch (Fido2VerificationException ex) when (ex.Code == Fido2ErrorCode.InvalidSignCount)
            {
                return await RefuseClonedAsync(audit, logger, credential);
            }
            catch (Fido2VerificationException ex)
            {
                logger.LogWarning("Passkey sign-in refused for user {UserId}: {Reason}", credential.UserId, ex.Message);
                return PasskeyInvalid();
            }

            // A stored counter above zero must keep rising. Fido2 lets a counter of 0 through; the
            // standard treats 0 after a nonzero count as the same clone signal.
            if (credential.SignCount != 0 && result.SignCount <= credential.SignCount)
                return await RefuseClonedAsync(audit, logger, credential);

            await credentials.UpdateSignCountAsync(
                credential.CredentialId, result.SignCount, DateTimeOffset.UtcNow.ToString("O"));

            var signedIn = await signIn.SignInAsync(
                account, AuthStackSite.For(context, options.Value, logger), credential.CredentialId);
            return TokenResponse.For(
                context, options.Value, auth, signedIn.User, signedIn.SessionId, prefix, redirectUrl: signedIn.RedirectUrl);
        });
    }

    private static AssertionOptions SignInOptions(
        Fido2Configuration config, PasskeyOptions passkeyOptions, PasskeyChallenge challenge) =>
        AssertionOptions.Create(
            config,
            Base64Url.DecodeFromChars(challenge.Challenge),
            allowedCredentials: [],
            UserVerificationRequirement.Required,
            PrfExtension(passkeyOptions));

    /// <summary>A counter that didn't rise means the key may have been copied off its authenticator.
    /// The sign-in fails, and the user's audit history records it for an admin to see.</summary>
    private static async Task<IResult> RefuseClonedAsync(
        IAuthStackAuditStore audit, ILogger logger, PasskeyCredential credential)
    {
        logger.LogWarning(
            "Passkey sign-in refused for user {UserId}: the signature counter did not rise, so the key may be cloned",
            credential.UserId);

        try
        {
            await audit.RecordAsync(new AuditEntry(
                credential.UserId, SystemActor, "passkey_counter_rejected", credential.CredentialId,
                DateTimeOffset.UtcNow.ToString("O")));
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Audit log write failed for user {UserId}", credential.UserId);
        }

        return PasskeyInvalid();
    }
}
