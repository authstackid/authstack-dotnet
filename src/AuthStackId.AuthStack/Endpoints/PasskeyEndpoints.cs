using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using Fido2NetLib;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Base64Url = System.Buffers.Text.Base64Url;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>WebAuthn registration and sign-in. Both ceremonies are fetch calls from authstack-ui,
/// not navigations, so they answer with bodies and issue the session directly, the way /register
/// does — there is no nonce and no /exchange.</summary>
internal static class PasskeyEndpoints
{
    /// <summary>The provider name passkey sessions and sign-in hooks carry.</summary>
    internal const string ProviderName = "passkey";

    private const int EmailCodeTtlMinutes = 10;

    // Half the 128 characters the EF Core column holds.
    private const int MaxDeviceNameLength = 64;

    // The actor recorded on an audit entry nobody triggered on purpose.
    private const string SystemActor = "authstack";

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

    // group is the RouteGroupBuilder already scoped to the authstack prefix.
    internal static void MapPasskeyRoutes(RouteGroupBuilder group, string prefix, IServiceProvider services)
    {
        var passkey = group.MapGroup("passkey");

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

        // POST /passkey/login/begin — a sign-in challenge. Takes no identifier and returns no
        // credential IDs: allowCredentials stays empty, so the browser offers whichever passkeys it
        // holds for this site, and the answer is the same for everyone.
        passkey.MapPost("login/begin", async (
            IAuthStackChallengeStore challenges,
            Fido2Configuration fido2Config,
            IOptions<PasskeyOptions> passkeyOptions) =>
        {
            var challenge = await CreateChallengeAsync(challenges, passkeyOptions.Value, userId: null, email: null);
            var signInOptions = SignInOptions(fido2Config, passkeyOptions.Value, challenge);
            return ContractResults.Ok(new { challengeId = challenge.ChallengeId, options = ToJsonElement(signInOptions.ToJson()) });
        });

        // POST /passkey/login/complete — verifies the assertion against the stored public key and
        // signs the user in.
        passkey.MapPost("login/complete", async (
            PasskeyLoginCompleteRequest body,
            IFido2 fido2,
            Fido2Configuration fido2Config,
            IAuthStackChallengeStore challenges,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackHooks hooks,
            IAuthStackStatsStore stats,
            IAuthStackAuditStore audit,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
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
            if (user.LockedAt is not null)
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
                        && args.UserHandle.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(credential.UserId))),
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

            var now = DateTimeOffset.UtcNow.ToString("O");
            await credentials.UpdateSignCountAsync(credential.CredentialId, result.SignCount, now);
            user.LastLoginAt = now;
            await users.RecordSignInAsync(user);

            return await SignInAsync(
                user, credential.CredentialId, isNew: false, hooks, stats, sessions, auth, options.Value, context, prefix, logger);
        });

        // GET /passkey/devices — the signed-in user's passkeys, oldest first.
        passkey.MapGet("devices", async (
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            var user = await GetSignedInUserAsync(context, auth, users, options.Value);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            var devices = (await credentials.GetForUserAsync(user.UserId)).Select(ToDevice).ToList();
            return ContractResults.Ok(new { devices });
        });

        // PATCH /passkey/devices/{credentialId} — renames one of the signed-in user's passkeys.
        passkey.MapPatch("devices/{credentialId}", async (
            string credentialId,
            PasskeyRenameRequest body,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            var user = await GetSignedInUserAsync(context, auth, users, options.Value);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            var name = body.Name?.Trim();
            if (string.IsNullOrEmpty(name) || name.Length > MaxDeviceNameLength || name.Any(char.IsControl))
                return Error(StatusCodes.Status400BadRequest, AuthStackErrorCodes.InvalidName,
                    $"A name is 1 to {MaxDeviceNameLength} characters.");

            // Another user's passkey answers like a missing one.
            var credential = await credentials.GetAsync(credentialId);
            if (credential is null || credential.UserId != user.UserId)
                return PasskeyNotFound();

            await credentials.RenameAsync(credentialId, name);
            var renamed = await credentials.GetAsync(credentialId);
            return renamed is null ? PasskeyNotFound() : ContractResults.Ok(ToDevice(renamed));
        });

        // DELETE /passkey/devices/{credentialId} — removes one of the signed-in user's passkeys, and the
        // sessions it signed in. The user's other sessions stay.
        passkey.MapDelete("devices/{credentialId}", async (
            string credentialId,
            IAuthStackCredentialStore credentials,
            IAuthStackSessionStore sessions,
            IAuthStackAuditStore audit,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            var user = await GetSignedInUserAsync(context, auth, users, options.Value);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            var credential = await credentials.GetAsync(credentialId);
            if (credential is null || credential.UserId != user.UserId)
                return PasskeyNotFound();

            // The passkey first, so nothing new can sign in with it; then the sessions it already
            // signed in. A sign-in or refresh that was mid-flight is caught at /refresh, which refuses
            // a session whose passkey is gone.
            await credentials.DeleteAsync(credentialId);
            await sessions.DeleteAllForCredentialAsync(user.UserId, credentialId);

            try
            {
                await audit.RecordAsync(new AuditEntry(
                    user.UserId, user.UserId, "passkey_removed", credentialId, DateTimeOffset.UtcNow.ToString("O")));
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Audit log write failed for user {UserId}", user.UserId);
            }

            return Results.NoContent();
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static async Task<PasskeyChallenge> CreateChallengeAsync(
        IAuthStackChallengeStore challenges, PasskeyOptions options, string? userId, string? email)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(options.ChallengeTtlMinutes);
        var challenge = new PasskeyChallenge
        {
            ChallengeId = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
            Challenge   = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
            UserId      = userId,
            Email       = email,
            ExpiresAt   = expiresAt.ToString("O"),
            Ttl         = expiresAt.ToUnixTimeSeconds(),
        };
        await challenges.CreateAsync(challenge);
        return challenge;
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

    private static AssertionOptions SignInOptions(
        Fido2Configuration config, PasskeyOptions passkeyOptions, PasskeyChallenge challenge) =>
        AssertionOptions.Create(
            config,
            Base64Url.DecodeFromChars(challenge.Challenge),
            allowedCredentials: [],
            UserVerificationRequirement.Required,
            PrfExtension(passkeyOptions));

    // One salt for the whole app, so a passkey gives the same output at every sign-in. A salt per
    // credential can't work with conditional UI: at login/begin nobody knows which passkey answers.
    private static AuthenticationExtensionsClientInputs? PrfExtension(PasskeyOptions options) =>
        options.EnablePrf
            ? new AuthenticationExtensionsClientInputs
            {
                PRF = new AuthenticationExtensionsPRFInputs
                {
                    Eval = new AuthenticationExtensionsPRFValues { First = PrfSalt(options.RelyingPartyId) },
                },
            }
            : null;

    /// <summary>The app's PRF salt: SHA-256 of "authstack-prf-v1:" and the RP ID. Not a secret.</summary>
    internal static byte[] PrfSalt(string relyingPartyId) =>
        SHA256.HashData(Encoding.UTF8.GetBytes("authstack-prf-v1:" + relyingPartyId));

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

    /// <summary>Issues the session and the access token, as /register does for an OAuth sign-up. The
    /// session records the passkey that signed it in, so removing that passkey can end it.</summary>
    private static async Task<IResult> SignInAsync(
        AuthStackUser user, string credentialId, bool isNew, IAuthStackHooks hooks, IAuthStackStatsStore stats,
        IAuthStackSessionStore sessions, IAuthService auth, AuthStackOptions opts, HttpContext context,
        string prefix, ILogger logger)
    {
        AuthStackResult hookResult;
        try { hookResult = await hooks.OnSignedInAsync(user, ProviderName, isNew); }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "OnSignedInAsync hook threw for passkey user {UserId}", user.UserId);
            hookResult = new AuthStackResult();
        }
        await SignInStatsRecorder.RecordAsync(stats, user.UserId, isNew, logger);

        var sessionId = auth.CreateRefreshToken();
        await sessions.CreateAsync(user.UserId, sessionId, ProviderName, DateTimeOffset.UtcNow.ToString("O"), credentialId);

        // Prevent caching of tokens by browsers and intermediary proxies
        context.Response.Headers.CacheControl = "no-store";
        AuthEndpoints.AppendRefreshCookie(context, opts, sessionId, prefix);
        var accessToken = auth.IssueAccessToken(user);
        var redirectUrl = HookRedirect.Of(hookResult, opts, logger);
        if (opts.UseAccessTokenCookie)
        {
            AuthEndpoints.AppendAccessTokenCookie(context, opts, accessToken);
            return ContractResults.Ok(new { accessTokenInCookie = true, redirectUrl });
        }
        return ContractResults.Ok(new { accessToken, redirectUrl });
    }

    /// <summary>The user AuthStack's own access token names: a bearer header, or in cookie mode its
    /// cookie. The same validation the admin API uses — no dependency on the app's JWT setup.</summary>
    private static async Task<AuthStackUser?> GetSignedInUserAsync(
        HttpContext context, IAuthService auth, IAuthStackUserStore users, AuthStackOptions opts)
    {
        const string bearerPrefix = "Bearer ";
        var header = context.Request.Headers.Authorization.ToString();
        var token = header.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase)
            ? header[bearerPrefix.Length..].Trim()
            : opts.UseAccessTokenCookie ? context.Request.Cookies[opts.AccessTokenCookieName] : null;
        if (string.IsNullOrEmpty(token))
            return null;

        var userId = auth.ValidateAccessToken(token)?.FindFirst("sub")?.Value;
        return userId is null ? null : await users.GetAsync(userId);
    }

    // Keyed, so a leaked code table can't be brute-forced offline: a 6-digit code has a million
    // values, and a plain hash of one protects nothing. The email is in the input so the same code
    // for two addresses hashes differently. The key is one of this purpose, derived from JwtSecret as
    // the state token's is (AuthService), so a value anyone can learn that is keyed with JwtSecret
    // itself, such as a token an app's own JWT setup accepts, tells nothing of this one.
    private static string HashCode(AuthStackOptions options, string email, string code) =>
        Convert.ToHexString(HMACSHA256.HashData(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes(options.JwtSecret), "authstack-passkey-email-code"u8),
            Encoding.UTF8.GetBytes($"passkey-email-code:{email}:{code}"))).ToLowerInvariant();

    private static JsonElement ToJsonElement(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    // What the device list shows. The public key, counter and AAGUID stay on the server.
    private static object ToDevice(PasskeyCredential c) =>
        new { credentialId = c.CredentialId, name = c.DeviceName, createdAt = c.CreatedAt, lastUsedAt = c.LastUsedAt };

    private static IResult CodeSent() =>
        ContractResults.Ok(new { message = "If the address can receive email, a code has been sent." });

    private static IResult Error(int statusCode, string code, string message) =>
        ContractResults.Error(statusCode, code, message);

    private static IResult CodeInvalid() =>
        Error(StatusCodes.Status400BadRequest, AuthStackErrorCodes.CodeInvalid, "That code is wrong or has expired.");

    private static IResult ChallengeInvalid() =>
        Error(StatusCodes.Status400BadRequest, AuthStackErrorCodes.ChallengeInvalid, "The request expired. Please try again.");

    private static IResult PasskeyInvalid() =>
        Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.PasskeyInvalid, "The passkey could not be verified.");

    private static IResult SignInRequired() =>
        Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.SignInRequired, "Sign in first.");

    private static IResult PasskeyNotFound() =>
        Error(StatusCodes.Status404NotFound, AuthStackErrorCodes.PasskeyNotFound, "That passkey isn't registered to your account.");

    private static IResult RegistrationConflict() =>
        Error(StatusCodes.Status409Conflict, AuthStackErrorCodes.RegistrationConflict, "Please start again.");

    private static IResult Locked() =>
        Error(StatusCodes.Status403Forbidden, AuthStackErrorCodes.UserLocked, "This account has been locked.");
}
