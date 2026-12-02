using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.EfCore;

public class AuthStackDbContext(
    DbContextOptions<AuthStackDbContext> options,
    IOptions<EfCoreOptions> efOptions) : DbContext(options)
{
    // A timestamp the stores write with ToString("O"), whose longest form, a DateTimeOffset's, is
    // 33 characters: 2026-11-25T16:45:13.1606310+00:00.
    private const int TimestampLength = 33;

    private readonly string _prefix = efOptions.Value.TablePrefix;

    internal DbSet<UserRow> Users => Set<UserRow>();
    internal DbSet<SessionRow> Sessions => Set<SessionRow>();
    internal DbSet<StateRow> States => Set<StateRow>();
    internal DbSet<MagicLinkTokenRow> MagicLinkTokens => Set<MagicLinkTokenRow>();
    internal DbSet<MagicLinkSendRow> MagicLinkSends => Set<MagicLinkSendRow>();
    internal DbSet<JtiNonceRow> JtiNonces => Set<JtiNonceRow>();
    internal DbSet<StatsCounterRow> StatsCounters => Set<StatsCounterRow>();
    internal DbSet<StatsActiveUserRow> StatsActiveUsers => Set<StatsActiveUserRow>();
    internal DbSet<AuditEntryRow> AuditEntries => Set<AuditEntryRow>();
    internal DbSet<PasskeyCredentialRow> PasskeyCredentials => Set<PasskeyCredentialRow>();
    internal DbSet<PasskeyChallengeRow> PasskeyChallenges => Set<PasskeyChallengeRow>();
    internal DbSet<SamlAttemptRow> SamlAttempts => Set<SamlAttemptRow>();
    internal DbSet<SamlAttemptCounterRow> SamlAttemptCounters => Set<SamlAttemptCounterRow>();
    internal DbSet<SamlProviderRow> SamlProviders => Set<SamlProviderRow>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<UserRow>(e =>
        {
            e.ToTable($"{_prefix}users");
            e.HasKey(u => u.UserId);
            e.Property(u => u.UserId).HasMaxLength(128);
            e.Property(u => u.Email).HasMaxLength(320);
            e.Property(u => u.Name).HasMaxLength(256);
            e.Property(u => u.CreatedAt).HasMaxLength(TimestampLength);
            e.Property(u => u.LastLoginAt).HasMaxLength(TimestampLength);
            e.Property(u => u.LockedAt).HasMaxLength(TimestampLength);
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
            e.Property(s => s.LoginAt).HasMaxLength(TimestampLength);
            // Matches PasskeyCredentialRow.CredentialId. Not indexed: a removal narrows by UserId first.
            e.Property(s => s.CredentialId).HasMaxLength(450);
            e.Property(s => s.CreatedAt).HasMaxLength(TimestampLength);
            e.Property(s => s.SuccessorSessionId).HasMaxLength(128);
            e.Property(s => s.RotatedAt).HasMaxLength(TimestampLength);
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
            e.Property(s => s.CsrfHash).HasMaxLength(64);
            e.Property(s => s.CreatedAt).HasMaxLength(TimestampLength);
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

        modelBuilder.Entity<MagicLinkSendRow>(e =>
        {
            e.ToTable($"{_prefix}magic_link_sends");
            e.HasKey(m => m.Email);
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
            e.Property(a => a.CreatedAt).HasMaxLength(TimestampLength);
            // Every read filters by UserId and sorts by CreatedAt — see EfCoreAuditStore.GetForUserAsync.
            e.HasIndex(a => new { a.UserId, a.CreatedAt });
        });

        modelBuilder.Entity<PasskeyCredentialRow>(e =>
        {
            e.ToTable($"{_prefix}passkey_credentials");
            e.HasKey(c => c.CredentialId);
            // Discoverable credentials have short IDs (16–64 bytes). 450 characters keeps the key
            // inside SQL Server's 900-byte index limit while leaving room for 330-byte IDs.
            e.Property(c => c.CredentialId).HasMaxLength(450);
            e.Property(c => c.UserId).HasMaxLength(128);
            e.Property(c => c.PublicKey).HasMaxLength(2048);
            e.Property(c => c.Aaguid).HasMaxLength(36);
            e.Property(c => c.DeviceName).HasMaxLength(128);
            e.Property(c => c.CreatedAt).HasMaxLength(TimestampLength);
            e.Property(c => c.LastUsedAt).HasMaxLength(TimestampLength);
            e.HasIndex(c => c.UserId);
        });

        modelBuilder.Entity<PasskeyChallengeRow>(e =>
        {
            e.ToTable($"{_prefix}passkey_challenges");
            e.HasKey(c => c.ChallengeId);
            e.Property(c => c.ChallengeId).HasMaxLength(64);
            e.Property(c => c.Challenge).HasMaxLength(64);
            e.Property(c => c.UserId).HasMaxLength(128);
            e.HasIndex(c => c.ExpiresAt);
        });

        modelBuilder.Entity<SamlAttemptRow>(e =>
        {
            e.ToTable($"{_prefix}saml_attempts");
            // A ring per provider: at most SamlAttemptRing.Size rows each, so no expiry column.
            e.HasKey(a => new { a.Provider, a.Slot });
            e.Property(a => a.Provider).HasMaxLength(64);
            e.Property(a => a.AttemptId).HasMaxLength(128);
        });

        modelBuilder.Entity<SamlAttemptCounterRow>(e =>
        {
            e.ToTable($"{_prefix}saml_attempt_counters");
            e.HasKey(c => c.Provider);
            e.Property(c => c.Provider).HasMaxLength(64);
        });

        modelBuilder.Entity<SamlProviderRow>(e =>
        {
            e.ToTable($"{_prefix}saml_providers");
            e.HasKey(p => p.Id);
            e.Property(p => p.Id).HasMaxLength(64);
        });
    }
}
