using Microsoft.EntityFrameworkCore;
using Myria.Server.Auth.Models;

namespace Myria.Server.Auth.Data
{
    public class AuthDbContext(DbContextOptions<AuthDbContext> options) : DbContext(options)
    {
        public DbSet<User> Users => Set<User>();
        public DbSet<PasswordResetRequest> PasswordResetRequests => Set<PasswordResetRequest>();
        public DbSet<ReleasedUsername> ReleasedUsernames => Set<ReleasedUsername>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            // NOCASE: "Benn" and "bENN" are the same name. Realms match account names
            // case-insensitively (presence, force-logout on reconnect), so two accounts differing
            // only in case could kick each other offline (security review 2026-11-25, A01 F3). With
            // the column collation, the unique index AND every `u.Username == x` comparison are
            // case-insensitive - login included. Same approach as the realm's Character.Name.
            modelBuilder.Entity<User>(e =>
            {
                e.HasIndex(u => u.Username).IsUnique();
                e.HasIndex(u => u.UsernameKey).IsUnique();
                e.Property(u => u.Username).HasMaxLength(50).UseCollation("NOCASE");
            });

            modelBuilder.Entity<ReleasedUsername>(e =>
                e.Property(r => r.Username).HasMaxLength(50).UseCollation("NOCASE"));

            modelBuilder.Entity<PasswordResetRequest>(e =>
            {
                e.HasOne(r => r.User).WithMany().HasForeignKey(r => r.UserId).OnDelete(DeleteBehavior.Cascade);
                e.HasIndex(r => r.TokenHash).IsUnique();
                e.HasIndex(r => r.Status);
            });
        }
    }
}
