namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

/// <summary>One counter's value for one period bucket — a narrow (Period, Counter) → Value table
/// rather than a wide row per period, since the counter set (SignUps, SignIns, SignIns:{provider},
/// ActiveUsers) is open-ended and provider names are configuration, not schema.</summary>
internal class StatsCounterRow
{
    public string Period { get; set; } = string.Empty;
    public string Counter { get; set; } = string.Empty;
    public long Value { get; set; }
}
