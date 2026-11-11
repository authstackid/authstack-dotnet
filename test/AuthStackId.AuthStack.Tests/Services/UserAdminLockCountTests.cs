using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Services;

/// <summary>The "Locked" gauge counts the locked users, so locking a locked user or unlocking an
/// unlocked one must leave it, and the record of who locked whom, alone.</summary>
public class UserAdminLockCountTests
{
    private sealed record Setup(TestWebApp Web, IServiceScope Scope)
    {
        public IAuthStackUserAdmin Admin => Scope.ServiceProvider.GetRequiredService<IAuthStackUserAdmin>();
        public IAuthStackUserStore Users => Scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();

        public async Task<long> LockedAsync() =>
            (await Scope.ServiceProvider.GetRequiredService<IAuthStackStatsStore>().GetAsync("all-time"))
                .Counters.GetValueOrDefault("Locked");
    }

    private static async Task<Setup> CreateAsync()
    {
        var web = await TestWebApp.CreateAsync();
        var setup = new Setup(web, web.GetServiceScope());
        await setup.Users.CreateAsync(new AuthStackUser
        {
            UserId = "u1", Email = "u1@example.com", Name = "U One",
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"), LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
        });
        return setup;
    }

    [Fact]
    public async Task Locking_a_locked_user_counts_them_once_and_keeps_who_locked_them()
    {
        var setup = await CreateAsync();
        await using var _ = setup.Web;
        using var __ = setup.Scope;
        await setup.Admin.LockAsync("u1", "admin-1", "first");
        var lockedAt = (await setup.Users.GetAsync("u1"))!.LockedAt;

        var again = await setup.Admin.LockAsync("u1", "admin-2", "second");

        Assert.Equal(UserAdminResult.Success, again);
        Assert.Equal(1, await setup.LockedAsync());
        var user = (await setup.Users.GetAsync("u1"))!;
        Assert.Equal("admin-1", user.LockedBy);
        Assert.Equal("first", user.LockReason);
        Assert.Equal(lockedAt, user.LockedAt);
    }

    [Fact]
    public async Task Locking_a_locked_user_again_still_ends_a_session_made_since_the_first_lock()
    {
        var setup = await CreateAsync();
        await using var _ = setup.Web;
        using var __ = setup.Scope;
        await setup.Admin.LockAsync("u1", "admin-1", null);
        // A sign-in that was in flight when the lock was set finishes after it.
        var sessions = setup.Scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();
        await sessions.CreateAsync("u1", "late-session", "test", DateTimeOffset.UtcNow.ToString("O"));

        await setup.Admin.LockAsync("u1", "admin-1", null);

        Assert.Null(await sessions.GetAsync("late-session"));
        Assert.Equal(1, await setup.LockedAsync());
    }

    [Fact]
    public async Task Unlocking_an_unlocked_user_leaves_the_count_alone()
    {
        var setup = await CreateAsync();
        await using var _ = setup.Web;
        using var __ = setup.Scope;

        var result = await setup.Admin.UnlockAsync("u1", "admin-1");

        Assert.Equal(UserAdminResult.Success, result);
        Assert.Equal(0, await setup.LockedAsync());
    }

    [Fact]
    public async Task Lock_then_unlock_counts_one_then_none()
    {
        var setup = await CreateAsync();
        await using var _ = setup.Web;
        using var __ = setup.Scope;

        await setup.Admin.LockAsync("u1", "admin-1", null);
        Assert.Equal(1, await setup.LockedAsync());
        await setup.Admin.UnlockAsync("u1", "admin-1");
        await setup.Admin.UnlockAsync("u1", "admin-1");

        Assert.Equal(0, await setup.LockedAsync());
        Assert.Null((await setup.Users.GetAsync("u1"))!.LockedAt);
    }
}
