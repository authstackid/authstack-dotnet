namespace AuthStackId.AuthStack.Storage.Redis;

public class RedisOptions
{
    /// <summary>Prefix applied to all Redis keys. Include the separator: "authstack:" not "authstack".
    /// Defaults to "authstack:".</summary>
    public string KeyPrefix { get; set; } = "authstack:";

    /// <summary>How long a rotated session tombstone is kept before expiry.
    /// Long enough for in-flight requests using the old token to fail gracefully: startup refuses a
    /// value shorter than <see cref="Configuration.AuthStackOptions.RotationGraceSeconds"/>.
    /// Defaults to 60 seconds.</summary>
    public TimeSpan RotationTombstoneTtl { get; set; } = TimeSpan.FromSeconds(60);
}
