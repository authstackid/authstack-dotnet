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
            e.HasIndex(u => u.Email).IsUnique();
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
    }
}
