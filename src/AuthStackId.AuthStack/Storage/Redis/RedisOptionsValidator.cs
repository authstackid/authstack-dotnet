using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.Redis;

/// <summary>Refuses Redis settings that would make the store drop a rotated session's marker before
/// the rotation grace ends, at startup rather than when two tabs refresh at once.</summary>
internal sealed class RedisOptionsValidator(IOptions<AuthStackOptions> auth) : IValidateOptions<RedisOptions>
{
    public ValidateOptionsResult Validate(string? name, RedisOptions options) =>
        RotationMarkerLifetime.Check("RedisOptions.RotationTombstoneTtl", options.RotationTombstoneTtl, auth.Value);
}
