using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Base64Url = System.Buffers.Text.Base64Url;
using static AuthStackId.AuthStack.Endpoints.PasskeyEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Passkey registration: the WebAuthn ceremony that adds a passkey to the signed-in
/// user's account. A person signs in another way first, by magic link or a provider, which proves
/// their address; the passkey then signs them in from then on.</summary>
internal static class PasskeyRegistrationEndpoints
{
    // ES256 first: the authenticator takes the first algorithm it supports, and P-256 keys are
    // smaller and faster. RS256 is there for Windows Hello's TPM authenticators, many of which only
    // make RSA keys.
    private static readonly IReadOnlyList<PubKeyCredParam> Algorithms =
    [
        new(COSE.Algorithm.ES256, PublicKeyCredentialType.PublicKey),
        new(COSE.Algorithm.RS256, PublicKeyCredentialType.PublicKey),
    ];

    // Discoverable, so conditional UI can offer the passkey with no email typed. User verification
    // required, so a passkey is always a biometric or PIN, never a bare touch.
    private static readonly AuthenticatorSelection Selection = new()
    {
        ResidentKey = ResidentKeyRequirement.Required,
        UserVerification = UserVerificationRequirement.Required,
    };

    // passkey is the RouteGroupBuilder already scoped to {prefix}/passkey.
    internal static void MapRegistrationRoutes(RouteGroupBuilder passkey)
    {
        // POST /passkey/register/begin — a registration challenge for the signed-in user. It takes no
        // body: the access token names the account.
        passkey.MapPost("register/begin", async (
            IAuthStackChallengeStore challenges,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthService auth,
            Fido2Configuration fido2Config,
            IOptions<AuthStackOptions> options,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context) =>
        {
            var user = await GetSignedInUserAsync(context, auth, users, options.Value);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            // The user's passkeys go in excludeCredentials, so the browser refuses to register a second
            // one on an authenticator that already holds one for this account.
            IReadOnlyList<PublicKeyCredentialDescriptor> exclude = (await credentials.GetForUserAsync(user.UserId))
                .Select(c => new PublicKeyCredentialDescriptor(Base64Url.DecodeFromChars(c.CredentialId)))
                .ToList();

            var challenge = await CreateChallengeAsync(challenges, passkeyOptions.Value, user.UserId);
            var registrationOptions = RegistrationOptions(fido2Config, passkeyOptions.Value, challenge, user.Email, user.Name, exclude);

            return ContractResults.Ok(new { challengeId = challenge.ChallengeId, options = ToJsonElement(registrationOptions.ToJson()) });
        });

        // POST /passkey/register/complete — verifies the new credential and stores its public key on
        // the account the challenge was made for. The user already has a session, so it answers 204.
        passkey.MapPost("register/complete", async (
            JsonBody<PasskeyRegisterCompleteRequest> json,
            IFido2 fido2,
            Fido2Configuration fido2Config,
            IAuthStackChallengeStore challenges,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (json.Failed)
                return json.Error;
            var body = json.Value;
            var challenge = string.IsNullOrEmpty(body.ChallengeId) ? null : await challenges.ConsumeAsync(body.ChallengeId);
            if (challenge?.UserId is null)
                return ChallengeInvalid();

            if (body.Credential is null)
                return PasskeyInvalid();

            RegisteredPublicKeyCredential registered;
            try
            {
                registered = await fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
                {
                    AttestationResponse = body.Credential,
                    OriginalOptions = RegistrationOptions(fido2Config, passkeyOptions.Value, challenge, "", "", []),
                    IsCredentialIdUniqueToUserCallback = async (args, _) =>
                        await credentials.GetAsync(Base64Url.EncodeToString(args.CredentialId)) is null,
                }, context.RequestAborted);
            }
            catch (Fido2VerificationException ex)
            {
                logger.LogWarning("Passkey registration refused for user {UserId}: {Reason}", challenge.UserId, ex.Message);
                return PasskeyInvalid();
            }

            // Read again: the account may have been deleted or locked since begin.
            var user = await users.GetAsync(challenge.UserId);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            var now = DateTimeOffset.UtcNow.ToString("O");
            try
            {
                await credentials.CreateAsync(new PasskeyCredential
                {
                    CredentialId = Base64Url.EncodeToString(registered.Id),
                    UserId       = user.UserId,
                    PublicKey    = Base64Url.EncodeToString(registered.PublicKey),
                    Aaguid       = registered.AaGuid.ToString(),
                    SignCount    = registered.SignCount,
                    CreatedAt    = now,
                    LastUsedAt   = now,
                });
            }
            catch (InvalidOperationException)
            {
                // The uniqueness callback above makes this a race between two registrations of one
                // credential, which only a replayed response could produce.
                return PasskeyInvalid();
            }

            return Results.NoContent();
        });
    }

    // Built the same way at begin and at complete: complete verifies against these options, so the
    // challenge, the algorithms, the user-verification requirement and the extensions must be the
    // ones the browser got.
    private static CredentialCreateOptions RegistrationOptions(
        Fido2Configuration config, PasskeyOptions passkeyOptions, PasskeyChallenge challenge, string name,
        string displayName, IReadOnlyList<PublicKeyCredentialDescriptor> exclude) =>
        CredentialCreateOptions.Create(
            config,
            Base64Url.DecodeFromChars(challenge.Challenge),
            new Fido2User { Id = UserHandle(challenge.UserId!), Name = name, DisplayName = displayName },
            Selection,
            // "none": synced passkeys rarely send an attestation, and asking for one can add a
            // consent prompt. Checking authenticator models is not something AuthStack does yet.
            AttestationConveyancePreference.None,
            exclude,
            PrfExtension(passkeyOptions),
            Algorithms);

    private static IResult SignInRequired() =>
        Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.SignInRequired, "Sign in first to add a passkey.");
}
