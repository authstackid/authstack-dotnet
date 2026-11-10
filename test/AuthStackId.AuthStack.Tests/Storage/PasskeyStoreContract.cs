using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The behaviour every IAuthStackChallengeStore and IAuthStackCredentialStore must share,
/// run against each backend by a subclass that supplies the stores.</summary>
public abstract class PasskeyStoreContract : ChallengeStoreContract
{
    protected abstract IAuthStackCredentialStore Credentials { get; }

    private static PasskeyCredential MakeCredential(string id, string userId = "user-1", string createdAt = "2026-10-01T00:00:00.0000000+00:00") => new()
    {
        CredentialId = id,
        UserId = userId,
        PublicKey = "pk-" + id,
        Aaguid = Guid.Empty.ToString(),
        SignCount = 0,
        CreatedAt = createdAt,
        LastUsedAt = createdAt,
    };

    [SkippableFact]
    public async Task Credential_CreateAndGet()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));

        var credential = await Credentials.GetAsync("cred-1");

        Assert.NotNull(credential);
        Assert.Equal("user-1", credential.UserId);
        Assert.Equal("pk-cred-1", credential.PublicKey);
        Assert.Null(await Credentials.GetAsync("cred-2"));
    }

    [SkippableFact]
    public async Task Credential_DuplicateIdIsRefused()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => Credentials.CreateAsync(MakeCredential("cred-1", userId: "user-2")));
        Assert.Equal("user-1", (await Credentials.GetAsync("cred-1"))!.UserId);
    }

    [SkippableFact]
    public async Task Credential_GetForUser_ReturnsOnlyTheirsOldestFirst()
    {
        await Credentials.CreateAsync(MakeCredential("cred-b", createdAt: "2026-10-02T00:00:00.0000000+00:00"));
        await Credentials.CreateAsync(MakeCredential("cred-a", createdAt: "2026-10-01T00:00:00.0000000+00:00"));
        await Credentials.CreateAsync(MakeCredential("cred-other", userId: "user-2"));

        var credentials = await Credentials.GetForUserAsync("user-1");

        Assert.Equal(["cred-a", "cred-b"], credentials.Select(c => c.CredentialId));
    }

    [SkippableFact]
    public async Task Credential_UpdateSignCount()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));

        await Credentials.UpdateSignCountAsync("cred-1", 7, "2026-10-24T00:00:00.0000000+00:00");

        var credential = await Credentials.GetAsync("cred-1");
        Assert.Equal(7, credential!.SignCount);
        Assert.Equal("2026-10-24T00:00:00.0000000+00:00", credential.LastUsedAt);
    }

    [SkippableFact]
    public async Task Credential_RenameChangesOnlyTheName()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));
        await Credentials.CreateAsync(MakeCredential("cred-2"));

        await Credentials.RenameAsync("cred-1", "MacBook Pro");

        var renamed = await Credentials.GetAsync("cred-1");
        Assert.Equal("MacBook Pro", renamed!.DeviceName);
        Assert.Equal("pk-cred-1", renamed.PublicKey);
        Assert.Equal("", (await Credentials.GetAsync("cred-2"))!.DeviceName);
    }

    [SkippableFact]
    public async Task Credential_RenameOfARemovedPasskeyCreatesNothing()
    {
        await Credentials.RenameAsync("cred-gone", "Ghost");

        Assert.Null(await Credentials.GetAsync("cred-gone"));
    }

    [SkippableFact]
    public async Task Credential_DeleteRemovesOnlyThatPasskey()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));
        await Credentials.CreateAsync(MakeCredential("cred-2"));

        await Credentials.DeleteAsync("cred-1");

        Assert.Null(await Credentials.GetAsync("cred-1"));
        Assert.Equal(["cred-2"], (await Credentials.GetForUserAsync("user-1")).Select(c => c.CredentialId));
    }

    [SkippableFact]
    public async Task Credential_DeleteOfAMissingPasskeyDoesNotThrow()
    {
        await Credentials.DeleteAsync("cred-gone");
    }

    [SkippableFact]
    public async Task Credential_DeletedIdCanBeRegisteredAgain()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));
        await Credentials.DeleteAsync("cred-1");

        await Credentials.CreateAsync(MakeCredential("cred-1", userId: "user-2"));

        Assert.Equal("user-2", (await Credentials.GetAsync("cred-1"))!.UserId);
    }
}
