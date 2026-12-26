using System.Globalization;
using System.Reflection;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>The day this build of AuthStack was released, in UTC, which a paid license key's term is
/// compared with: the key works on every build released on or before the last day of its term, whatever
/// the clock says.</summary>
/// <remarks>
/// Compiled in, never read from configuration, as the trusted keys are: a setting could give an old key
/// a newer build. A package build passes it as the MSBuild property <c>AuthStackReleaseDate</c>,
/// <c>YYYY-MM-DD</c>, which the project writes into the assembly's metadata and checks is a real day.
/// The publish workflow passes the day of its run, taken once in its first job. A build without it takes the
/// day it is built: local and CI builds, which are never distributed.
/// </remarks>
/// <param name="Day">The day of the release.</param>
internal sealed record ReleaseDate(DateOnly Day)
{
    /// <summary>The assembly metadata key the project stores the day under.</summary>
    public const string AssemblyMetadataKey = "AuthStack.ReleaseDate";

    /// <summary>The start of <see cref="Day"/>, 00:00 UTC: a key whose term ends any time on that day
    /// covers this build.</summary>
    public DateTimeOffset Start => new(Day.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);

    /// <summary>The day written into this assembly at build time.</summary>
    /// <returns>This build's release date.</returns>
    /// <exception cref="InvalidOperationException">The assembly carries no day, or one that isn't
    /// <c>YYYY-MM-DD</c>: it was built some other way than its project, which always writes one.</exception>
    public static ReleaseDate FromAssembly()
    {
        var written = typeof(ReleaseDate).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(attribute => attribute.Key == AssemblyMetadataKey)?.Value;

        if (!DateOnly.TryParseExact(written, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
            throw new InvalidOperationException(
                $"This build of AuthStack carries no release date ({AssemblyMetadataKey} is '{written}'). Build it from its project, which writes one.");

        return new ReleaseDate(day);
    }
}
