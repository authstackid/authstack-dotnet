using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.EfCore;

/// <summary>Refuses EF Core settings that would make the store drop a rotated session's marker before
/// the rotation grace ends, at startup rather than when two tabs refresh at once.</summary>
internal sealed class EfCoreOptionsValidator(IOptions<AuthStackOptions> auth) : IValidateOptions<EfCoreOptions>
{
    public ValidateOptionsResult Validate(string? name, EfCoreOptions options) =>
        RotationMarkerLifetime.Check("EfCoreOptions.RotationTombstoneTtl", options.RotationTombstoneTtl, auth.Value);
}
