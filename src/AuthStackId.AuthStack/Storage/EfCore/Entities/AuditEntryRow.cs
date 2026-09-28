namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

/// <summary>One admin action, insert-only and never looked up by a natural key — a plain identity
/// PK, unlike StatsCounterRow/StatsActiveUserRow, which are upserted by (Period, ...) and need a
/// composite key to do that.</summary>
internal class AuditEntryRow
{
    public int    Id        { get; set; }
    public string UserId    { get; set; } = string.Empty;
    public string ActorId   { get; set; } = string.Empty;
    public string Action    { get; set; } = string.Empty;
    public string? Detail   { get; set; }
    public string CreatedAt { get; set; } = string.Empty;
}
