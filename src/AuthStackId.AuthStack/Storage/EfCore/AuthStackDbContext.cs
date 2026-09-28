using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.EfCore;

public class AuthStackDbContext(
    DbContextOptions<AuthStackDbContext> options,
    IOptions<EfCoreOptions> efOptions) : DbContext(options)
{
    private readonly string _prefix = efOptions.Value.TablePrefix;

    internal DbSet<UserRow> Users => Set<UserRow>();
    internal DbSet<SessionRow> Sessions => Set<SessionRow>();
    internal DbSet<StateRow> States => Set<StateRow>();
    internal DbSet<MagicLinkTokenRow> MagicLinkTokens => Set<MagicLinkTokenRow>();
    internal DbSet<JtiNonceRow> JtiNonces => Set<JtiNonceRow>();
    internal DbSet<StatsCounterRow> StatsCounters => Set<StatsCounterRow>();
    internal DbSet<StatsActiveUserRow> StatsActiveUsers => Set<StatsActiveUserRow>();
    internal DbSet<AuditEntryRow> AuditEntries => Set<AuditEntryRow>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<UserRow>(e =>
        {
            e.ToTable($"{_prefix}users");
            e.HasKey(u => u.UserId);
            e.Property(u => u.UserId).HasMaxLength(128);
            e.Property(u => u.Email).HasMaxLength(320);
            e.Property(u => u.Name).HasMaxLength(256);
            e.Property(u => u.CreatedAt).HasMaxLength(32);
            e.Property(u => u.LastLoginAt).HasMaxLength(32);
            e.Property(u => u.LockedAt).HasMaxLength(32);
            e.Property(u => u.LockedBy).HasMaxLength(128);
            e.Property(u => u.LockReason).HasMaxLength(500);
            e.HasIndex(u => u.Email).IsUnique();
            // Newest-first listing for the admin Users page.
            e.HasIndex(u => u.CreatedAt);
        });

        modelBuilder.Entity<SessionRow>(e =>
        {
            e.ToTable($"{_prefix}sessions");
            e.HasKey(s => s.SessionId);
            e.Property(s => s.SessionId).HasMaxLength(128);
            e.Property(s => s.UserId).HasMaxLength(128);
            e.Property(s => s.Provider).HasMaxLength(64);
            e.Property(s => s.LoginAt).HasMaxLength(32);
            e.Property(s => s.CreatedAt).HasMaxLength(32);
            e.Property(s => s.SuccessorSessionId).HasMaxLength(128);
            e.Property(s => s.RotatedAt).HasMaxLength(32);
            e.HasIndex(s => s.UserId);
            e.HasIndex(s => s.ExpiresAt);
        });

        modelBuilder.Entity<StateRow>(e =>
        {
            e.ToTable($"{_prefix}states");
            e.HasKey(s => s.StateToken);
            e.Property(s => s.StateToken).HasMaxLength(256);
            e.Property(s => s.UserId).HasMaxLength(128);
            e.Property(s => s.SessionId).HasMaxLength(128);
            e.Property(s => s.Email).HasMaxLength(320);
            e.Property(s => s.Name).HasMaxLength(256);
            e.Property(s => s.Provider).HasMaxLength(64);
            e.Property(s => s.RedirectUrl).HasMaxLength(2048);
            e.Property(s => s.CodeVerifier).HasMaxLength(256);
            e.Property(s => s.CreatedAt).HasMaxLength(32);
            e.HasIndex(s => s.ExpiresAt);
        });

        modelBuilder.Entity<MagicLinkTokenRow>(e =>
        {
            e.ToTable($"{_prefix}magic_link_tokens");
            e.HasKey(m => m.TokenHash);
            e.Property(m => m.TokenHash).HasMaxLength(128);
            e.Property(m => m.Email).HasMaxLength(320);
            e.HasIndex(m => m.ExpiresAt);
        });

        modelBuilder.Entity<JtiNonceRow>(e =>
        {
            e.ToTable($"{_prefix}jti_nonces");
            e.HasKey(j => j.Jti);
            e.Property(j => j.Jti).HasMaxLength(256);
            e.HasIndex(j => j.ExpiresAt);
        });

        modelBuilder.Entity<StatsCounterRow>(e =>
        {
            e.ToTable($"{_prefix}stats");
            e.HasKey(s => new { s.Period, s.Counter });
            e.Property(s => s.Period).HasMaxLength(16);
            e.Property(s => s.Counter).HasMaxLength(128);
        });

        modelBuilder.Entity<StatsActiveUserRow>(e =>
        {
            e.ToTable($"{_prefix}stats_active_users");
            e.HasKey(s => new { s.Period, s.UserId });
            e.Property(s => s.Period).HasMaxLength(16);
            e.Property(s => s.UserId).HasMaxLength(128);
        });

        modelBuilder.Entity<AuditEntryRow>(e =>
        {
            e.ToTable($"{_prefix}audit_entries");
            e.HasKey(a => a.Id);
            e.Property(a => a.UserId).HasMaxLength(128);
            e.Property(a => a.ActorId).HasMaxLength(128);
            e.Property(a => a.Action).HasMaxLength(64);
            e.Property(a => a.Detail).HasMaxLength(500);
            e.Property(a => a.CreatedAt).HasMaxLength(32);
            // Every read filters by UserId and sorts by CreatedAt — see EfCoreAuditStore.GetForUserAsync.
            e.HasIndex(a => new { a.UserId, a.CreatedAt });
        });
    }
}
