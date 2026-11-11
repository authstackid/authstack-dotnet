using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Checks that a store keeps the marker a rotated session leaves for at least as long as
/// <see cref="AuthStackOptions.RotationGraceSeconds"/>. The marker is what a crossed refresh is forwarded
/// by, so a store that drops it sooner silently stops honouring the grace.</summary>
internal static class RotationMarkerLifetime
{
    internal static ValidateOptionsResult Check(string setting, TimeSpan lifetime, AuthStackOptions auth) =>
        lifetime.TotalSeconds >= auth.RotationGraceSeconds
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                $"{setting} ({lifetime.TotalSeconds:0.##} seconds) is shorter than AuthStackOptions.RotationGraceSeconds " +
                $"({auth.RotationGraceSeconds}). The store would drop the marker of a rotated session before the " +
                "grace ends, and a refresh that crosses another one would no longer be forwarded.");
}
