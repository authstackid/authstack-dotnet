namespace AuthStackId.AuthStack.Storage.EfCore;

public class EfCoreOptions
{
    /// <summary>Prefix applied to all table names. Include the separator: "authstack_" not "authstack".
    /// Defaults to "authstack_".</summary>
    public string TablePrefix { get; set; } = "authstack_";

    /// <summary>How long a rotated session tombstone is kept before expiry.
    /// Long enough for in-flight requests using the old token to fail gracefully: startup refuses a
    /// value shorter than <see cref="Configuration.AuthStackOptions.RotationGraceSeconds"/>.
    /// Defaults to 60 seconds.</summary>
    public TimeSpan RotationTombstoneTtl { get; set; } = TimeSpan.FromSeconds(60);
}
