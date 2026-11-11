using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>What recording a sign-in must do on every IAuthStackUserStore, run against each backend by
/// a subclass that supplies the store.</summary>
public abstract class UserStoreSignInContract
{
    protected abstract IAuthStackUserStore Users { get; }

    private const string StoredLastLogin = "2026-10-01T00:00:00.0000000+00:00";
    private const string NewLastLogin = "2026-11-01T00:00:00.0000000+00:00";

    private static AuthStackUser MakeUser(string id = "user-1") => new()
    {
        UserId = id,
        Email = id + "@example.com",
        Name = "Test User",
        CreatedAt = StoredLastLogin,
        LastLoginAt = StoredLastLogin,
    };

    private static ProviderIdentity MakeIdentity(string subject) => new()
    {
        Subject = subject,
        FirstSeenAt = NewLastLogin,
        LastSeenAt = NewLastLogin,
    };

    [SkippableFact]
    public async Task RecordSignIn_WritesTheLastLoginAndTheIdentities()
    {
        await Users.CreateAsync(MakeUser());
        var signedIn = MakeUser();
        signedIn.LastLoginAt = NewLastLogin;
        signedIn.Identities["google"] = MakeIdentity("sub-1");

        await Users.RecordSignInAsync(signedIn);

        var stored = await Users.GetAsync("user-1");
        Assert.NotNull(stored);
        Assert.Equal(NewLastLogin, stored.LastLoginAt);
        Assert.Equal("sub-1", stored.Identities["google"].Subject);
    }

    [SkippableFact]
    public async Task RecordSignIn_KeepsALockSetAfterTheUserWasRead()
    {
        await Users.CreateAsync(MakeUser());

        // The sign-in has read the user, unlocked, and is waiting on its provider or a hook.
        var read = MakeUser();

        // An admin locks the user meanwhile.
        var toLock = await Users.GetAsync("user-1");
        Assert.NotNull(toLock);
        toLock.LockedAt = NewLastLogin;
        toLock.LockedBy = "admin-1";
        toLock.LockReason = "abuse";
        await Users.SaveAsync(toLock);

        read.LastLoginAt = NewLastLogin;
        read.Identities["google"] = MakeIdentity("sub-1");
        await Users.RecordSignInAsync(read);

        var stored = await Users.GetAsync("user-1");
        Assert.NotNull(stored);
        Assert.Equal(NewLastLogin, stored.LockedAt);
        Assert.Equal("admin-1", stored.LockedBy);
        Assert.Equal("abuse", stored.LockReason);
        Assert.Equal(NewLastLogin, stored.LastLoginAt);
    }

    [SkippableFact]
    public async Task RecordSignIn_ForAnIdThatIsNotStoredCreatesNothing()
    {
        await Users.RecordSignInAsync(MakeUser("nobody"));

        Assert.Null(await Users.GetAsync("nobody"));
    }
}
