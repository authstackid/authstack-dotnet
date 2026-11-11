using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

internal class EfCoreStateStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackStateStore
{
    private const int StateTtlMinutes = 10;
    private const int JtiTtlMinutes = 5; // matches the JWT lifetime used in InMemoryStateStore

    public async Task CreateAsync(string stateToken, string? codeVerifier = null)
    {
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(StateTtlMinutes);
        await using var ctx = factory.CreateDbContext();
        ctx.States.Add(new StateRow
        {
            StateToken = stateToken,
            CodeVerifier = codeVerifier,
            ExpiresAt = expiresAt.ToUnixTimeSeconds(),
            CreatedAt = now.ToString("O")
        });
        await ctx.SaveChangesAsync();
    }

    public async Task<AuthStackState?> GetAsync(string stateToken)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.States
            .FirstOrDefaultAsync(s => s.StateToken == stateToken && s.ExpiresAt > now);
        return row is null ? null : ToModel(row);
    }

    public async Task<AuthStackState?> ConsumeAsync(string stateToken)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.States
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.StateToken == stateToken && s.ExpiresAt > now);
        if (row is null) return null;

        // Several callers can read the row; the delete decides which of them gets it. The database
        // serialises the deletes, so exactly one of them removes the row and sees a count of 1.
        var deleted = await ctx.States.Where(s => s.StateToken == stateToken).ExecuteDeleteAsync();
        return deleted == 1 ? ToModel(row) : null;
    }

    public async Task PendAsync(string stateToken, string provider, AuthStackUserInfo info)
    {
        var verifiedBy = EmailVerificationText.ToText(info.VerifiedBy);

        await using var ctx = factory.CreateDbContext();
        await ctx.States
            .Where(s => s.StateToken == stateToken)
            .ExecuteUpdateAsync(s => s
                .SetProperty(e => e.Email, info.Email)
                .SetProperty(e => e.Name, info.Name)
                .SetProperty(e => e.Provider, provider)
                .SetProperty(e => e.Subject, info.Subject)
                .SetProperty(e => e.VerifiedBy, verifiedBy));
    }

    public async Task CompleteAsync(string stateToken, string userId, string sessionId, string? redirectUrl = null)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.States
            .Where(s => s.StateToken == stateToken)
            .ExecuteUpdateAsync(s => s
                .SetProperty(e => e.UserId, userId)
                .SetProperty(e => e.SessionId, sessionId)
                .SetProperty(e => e.RedirectUrl, redirectUrl));
    }

    public async Task DeleteAsync(string stateToken)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.States.Where(s => s.StateToken == stateToken).ExecuteDeleteAsync();
    }

    public async Task MarkEmailRevealedAsync(string stateToken)
    {
        await using var ctx = factory.CreateDbContext();
        await ctx.States
            .Where(s => s.StateToken == stateToken)
            .ExecuteUpdateAsync(s => s.SetProperty(e => e.IsEmailRevealed, true));
    }

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        await using var ctx = factory.CreateDbContext();
        ctx.JtiNonces.Add(new JtiNonceRow
        {
            Jti = jti,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(JtiTtlMinutes).ToUnixTimeSeconds()
        });
        try
        {
            await ctx.SaveChangesAsync();
            return true;
        }
        catch (DbUpdateException ex) when (IsUniqueConstraintViolation(ex))
        {
            return false;
        }
    }

    private static bool IsUniqueConstraintViolation(DbUpdateException ex)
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

    private static AuthStackState ToModel(StateRow row) => new()
    {
        StateToken = row.StateToken,
        UserId = row.UserId,
        SessionId = row.SessionId,
        Email = row.Email,
        Name = row.Name,
        Provider = row.Provider,
        Subject = row.Subject,
        VerifiedBy = EmailVerificationText.FromText(row.VerifiedBy),
        RedirectUrl = row.RedirectUrl,
        CodeVerifier = row.CodeVerifier,
        IsEmailRevealed = row.IsEmailRevealed,
        ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(row.ExpiresAt).ToString("O"),
        Ttl = row.ExpiresAt,
        CreatedAt = row.CreatedAt
    };
}
