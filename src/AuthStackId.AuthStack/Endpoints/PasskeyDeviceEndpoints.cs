using System.Buffers.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static AuthStackId.AuthStack.Endpoints.PasskeyEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The signed-in user's passkeys: list them, rename one, remove one with the sessions it
/// signed in.</summary>
internal static class PasskeyDeviceEndpoints
{
    // Half the 128 characters the EF Core column holds.
    private const int MaxDeviceNameLength = 64;

    // passkey is the RouteGroupBuilder already scoped to {prefix}/passkey.
    internal static void MapDeviceRoutes(RouteGroupBuilder passkey)
    {
        // GET /passkey/devices — the signed-in user's passkeys, oldest first.
        passkey.MapGet("devices", async (
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            IOptions<PasskeyOptions> passkeyOptions,
            HttpContext context) =>
        {
            var user = await GetSignedInUserAsync(context, auth, users, options.Value);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            var devices = (await credentials.GetForUserAsync(user.UserId)).Select(ToDevice).ToList();

            // What a browser needs to be told which passkeys the user still has (the WebAuthn signal API),
            // sent with an empty list too: that is how the browser forgets the last one.
            return ContractResults.Ok(new
            {
                devices,
                rpId = passkeyOptions.Value.RelyingPartyId,
                userId = Base64Url.EncodeToString(UserHandle(user.UserId)),
            });
        });

        // PATCH /passkey/devices/{credentialId} — renames one of the signed-in user's passkeys.
        passkey.MapPatch("devices/{credentialId}", async (
            string credentialId,
            JsonBody<PasskeyRenameRequest> json,
            IAuthStackCredentialStore credentials,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context) =>
        {
            if (json.Failed)
                return json.Error;

            var user = await GetSignedInUserAsync(context, auth, users, options.Value);
            if (user is null)
                return SignInRequired();
            if (user.LockedAt is not null)
                return Locked();

            var name = json.Value.Name?.Trim();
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

    // What the device list shows. The public key, counter and AAGUID stay on the server.
    private static object ToDevice(PasskeyCredential c) =>
        new { credentialId = c.CredentialId, name = c.DeviceName, createdAt = c.CreatedAt, lastUsedAt = c.LastUsedAt };

    private static IResult SignInRequired() =>
        Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.SignInRequired, "Sign in first.");

    private static IResult PasskeyNotFound() =>
        Error(StatusCodes.Status404NotFound, AuthStackErrorCodes.PasskeyNotFound, "That passkey isn't registered to your account.");
}
