namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A clock a test moves on by hand, for a store that reads the time from a
/// <see cref="TimeProvider"/>.</summary>
internal sealed class TestTimeProvider : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}
