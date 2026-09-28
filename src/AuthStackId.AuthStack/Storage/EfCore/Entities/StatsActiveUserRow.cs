namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

/// <summary>One user's membership in one period bucket's active set — the row's existence is the
/// fact, there is no Value column. A period's ActiveUsers count is COUNT(*) over rows with that
/// Period, which is what guarantees a wider period (a month) never counts fewer active users than a
/// narrower period it contains (one of its weeks): a sign-in inserts into every bucket its moment
/// falls into, at every granularity, at once, and a repeat insert for the same (Period, UserId) is
/// caught and discarded.</summary>
internal class StatsActiveUserRow
{
    public string Period { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
}
