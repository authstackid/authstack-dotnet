using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Base64Url = System.Buffers.Text.Base64Url;
using static AuthStackId.AuthStack.Endpoints.PasskeyEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>Passkey registration: the email code that proves an address, then the WebAuthn
/// ceremony that makes the passkey, for a new account, an account whose devices are gone, or the
/// signed-in user.</summary>
internal static class PasskeyRegistrationEndpoints
{
    private const int EmailCodeTtlMinutes = 10;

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
    internal static void MapRegistrationRoutes(RouteGroupBuilder passkey, string prefix, IServiceProvider services)
    {
        // The code goes out through the magic-link email settings. Without them there is no sign-up
        // by email: a passkey can only be added by a user who is already signed in.
        if (services.GetRequiredService<IOptions<MagicLinkOptions>>().Value.IsConfigured)
        {
            // POST /passkey/register/code — emails a 6-digit code that proves the address. Answers
            // the same whether or not the address has an account; the rate limit applies to every
            // address alike, so its 429 says nothing about one either.
            passkey.MapPost("register/code", async (
                PasskeyCodeRequest body,
                IAuthStackChallengeStore challenges,
                IAuthStackUserStore users,
                IPasskeyCodeEmailTemplate template,
                IEmailSender emailSender,
                IOptions<MagicLinkOptions> mlOptions,
                IOptions<PasskeyOptions> passkeyOptions,
                IOptions<AuthStackOptions> options,
                ILogger<AuthService> logger) =>
            {
                if (!SignInEmail.TryNormalize(body.Email, out var email))
                    return Error(StatusCodes.Status400BadRequest, AuthStackErrorCodes.InvalidEmail, "A valid email address is required.");

                var code      = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
                var expiresAt = DateTimeOffset.UtcNow.AddMinutes(EmailCodeTtlMinutes);
                if (!await challenges.PutEmailCodeAsync(
                        email, HashCode(options.Value, email, code), expiresAt, passkeyOptions.Value.CodeSendLimit))
                    return Error(StatusCodes.Status429TooManyRequests, AuthStackErrorCodes.RateLimited,
                        "Too many codes for this address. Try again later.");

                // Checked after the rate limit so a locked address answers exactly like any other.
                if ((await users.GetByEmailAsync(email))?.LockedAt is not null)
                    return CodeSent();

                MagicLinkEmailContent content;
                try
                {
                    content = await template.BuildAsync(new PasskeyCodeTemplateContext
                    {
                        Code             = code,
                        ExpiryMinutes    = EmailCodeTtlMinutes,
                        RecipientAddress = email,
                    });
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Passkey code template build failed for {Email}", email);
                    return ContractResults.ServerError("The code email could not be built.");
                }

                try
                {
                    await emailSender.SendAsync(new EmailMessage
                    {
                        To      = email,
                        From    = mlOptions.Value.FromAddress,
                        Subject = content.Subject,
                        Html    = content.Html,
                        Text    = content.Text,
                    });
                }
                catch (Exception ex)
                {
                    // Logged but not surfaced, as at magic-link send: the answer is the same either way.
                    logger.LogError(ex, "Passkey code email delivery failed for {Email}", email);
                }

                return CodeSent();
            });
        }

        // POST /passkey/register/begin — a registration challenge, for an email with its code (sign-up,
        // or a new passkey for an account whose devices are gone) or for the signed-in user.
        passkey.MapPost("register/begin", async (
            PasskeyRegisterBeginRequest body,
            IAuthStackChallengeStore challenges,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthService auth,
            Fido2Configuration fido2Config,
            IOptions<AuthStackOptions> options,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context) =>
        {
            AuthStackUser? existing;
            string userId;
            string? email;

            if (body.Email is not null || body.Code is not null)
            {
                if (!SignInEmail.TryNormalize(body.Email, out var codeEmail) || string.IsNullOrWhiteSpace(body.Code))
                    return CodeInvalid();

                // People paste codes with spaces in them; the code itself is digits only.
                var code = body.Code.Replace(" ", "").Trim();
                if (!await challenges.ConsumeEmailCodeAsync(codeEmail, HashCode(options.Value, codeEmail, code)))
                    return CodeInvalid();

                // The code proved the address, the same proof a magic link gives — so an existing
                // account gets the passkey, after the same lock check a magic-link sign-in makes.
                existing = await users.GetByEmailAsync(codeEmail);
                if (existing?.LockedAt is not null)
                    return Locked();

                userId = existing?.UserId ?? Guid.NewGuid().ToString("N");
                email  = codeEmail;
            }
            else
            {
                existing = await GetSignedInUserAsync(context, auth, users, options.Value);
                if (existing is null)
                    return Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.SignInRequired,
                        "Sign in first to add a passkey.");
                if (existing.LockedAt is not null)
                    return Locked();

                userId = existing.UserId;
                email  = null;
            }

            // The user's passkeys go in excludeCredentials, so the browser refuses to register a second
            // one on an authenticator that already holds one for this account.
            IReadOnlyList<PublicKeyCredentialDescriptor> exclude = existing is null
                ? []
                : (await credentials.GetForUserAsync(userId))
                    .Select(c => new PublicKeyCredentialDescriptor(Base64Url.DecodeFromChars(c.CredentialId)))
                    .ToList();

            var challenge = await CreateChallengeAsync(challenges, passkeyOptions.Value, userId, email);
            var name = existing?.Email ?? email!;
            var registrationOptions = RegistrationOptions(fido2Config, passkeyOptions.Value, challenge, name, existing?.Name ?? name, exclude);

            return ContractResults.Ok(new { challengeId = challenge.ChallengeId, options = ToJsonElement(registrationOptions.ToJson()) });
        });

        // POST /passkey/register/complete — verifies the new credential and stores its public key. A
        // registration by email code creates the account if it is new and signs the user in; one by
        // a signed-in user only adds the passkey, since that user already has a session.
        passkey.MapPost("register/complete", async (
            PasskeyRegisterCompleteRequest body,
            IFido2 fido2,
            Fido2Configuration fido2Config,
            IAuthStackChallengeStore challenges,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackHooks hooks,
            IAuthStackStatsStore stats,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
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
                    OriginalOptions = RegistrationOptions(fido2Config, passkeyOptions.Value, challenge, challenge.Email ?? "", challenge.Email ?? "", []),
                    IsCredentialIdUniqueToUserCallback = async (args, _) =>
                        await credentials.GetAsync(Base64Url.EncodeToString(args.CredentialId)) is null,
                }, context.RequestAborted);
            }
            catch (Fido2VerificationException ex)
            {
                logger.LogWarning("Passkey registration refused for user {UserId}: {Reason}", challenge.UserId, ex.Message);
                return PasskeyInvalid();
            }

            var now = DateTimeOffset.UtcNow.ToString("O");
            AuthStackUser user;
            var isNew = false;

            if (challenge.Email is not null)
            {
                var existing = await users.GetByEmailAsync(challenge.Email);
                if (existing is null)
                {
                    user = new AuthStackUser
                    {
                        UserId      = challenge.UserId,
                        Email       = challenge.Email,
                        Name        = challenge.Email, // placeholder, as at magic link — app can update via hooks
                        CreatedAt   = now,
                        LastLoginAt = now,
                    };
                    try { await users.CreateAsync(user); isNew = true; }
                    catch (InvalidOperationException) { return RegistrationConflict(); }
                }
                // The passkey's user handle is the user ID chosen at begin. An account created for
                // this email since then has another ID, and the passkey would never sign into it.
                else if (existing.UserId != challenge.UserId)
                    return RegistrationConflict();
                else if (existing.LockedAt is not null)
                    return Locked();
                else
                {
                    user = existing;
                    user.LastLoginAt = now;
                    await users.RecordSignInAsync(user);
                }
            }
            else
            {
                var signedIn = await users.GetAsync(challenge.UserId);
                if (signedIn is null)
                    return Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.SignInRequired,
                        "Sign in first to add a passkey.");
                if (signedIn.LockedAt is not null)
                    return Locked();
                user = signedIn;
            }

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

            if (challenge.Email is null)
                return Results.NoContent();

            return await SignInAsync(
                user, Base64Url.EncodeToString(registered.Id), isNew, hooks, stats, sessions, auth, options.Value, context, prefix, logger);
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
            new Fido2User { Id = Encoding.UTF8.GetBytes(challenge.UserId!), Name = name, DisplayName = displayName },
            Selection,
            // "none": synced passkeys rarely send an attestation, and asking for one can add a
            // consent prompt. Checking authenticator models is not something AuthStack does yet.
            AttestationConveyancePreference.None,
            exclude,
            PrfExtension(passkeyOptions),
            Algorithms);

    // Keyed, so a leaked code table can't be brute-forced offline: a 6-digit code has a million
    // values, and a plain hash of one protects nothing. The email is in the input so the same code
    // for two addresses hashes differently. The key is one of this purpose, derived from JwtSecret as
    // the state token's is (AuthService), so a value anyone can learn that is keyed with JwtSecret
    // itself, such as a token an app's own JWT setup accepts, tells nothing of this one.
    private static string HashCode(AuthStackOptions options, string email, string code) =>
        Convert.ToHexString(HMACSHA256.HashData(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes(options.JwtSecret), "authstack-passkey-email-code"u8),
            Encoding.UTF8.GetBytes($"passkey-email-code:{email}:{code}"))).ToLowerInvariant();

    private static IResult CodeSent() =>
        ContractResults.Ok(new { message = "If the address can receive email, a code has been sent." });

    private static IResult CodeInvalid() =>
        Error(StatusCodes.Status400BadRequest, AuthStackErrorCodes.CodeInvalid, "That code is wrong or has expired.");

    private static IResult RegistrationConflict() =>
        Error(StatusCodes.Status409Conflict, AuthStackErrorCodes.RegistrationConflict, "Please start again.");
}
