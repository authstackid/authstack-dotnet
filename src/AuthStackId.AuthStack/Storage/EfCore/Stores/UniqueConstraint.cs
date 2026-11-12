using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

/// <summary>Tells a save that lost to a row with the same key or unique index from any other failure,
/// on each database the EF Core stores run on.</summary>
internal static class UniqueConstraint
{
    /// <summary>Whether <paramref name="ex"/> is the database refusing a duplicate key or unique value.</summary>
    internal static bool IsViolation(DbUpdateException ex)
    {
        var inner = ex.InnerException;
        if (inner is null) return false;

        // SQLite: SQLITE_CONSTRAINT = 19. In concurrent scenarios the message may read
        // "not an error" rather than "UNIQUE constraint failed: ..." so check the code directly.
        if (inner.GetType().Name == "SqliteException")
        {
            var code = inner.GetType().GetProperty("SqliteErrorCode")?.GetValue(inner);
            return code is 19;
        }

        var msg = inner.Message;
        return msg.Contains("UNIQUE", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("duplicate key", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("Duplicate entry", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("constraint failed", StringComparison.OrdinalIgnoreCase);
    }
}
