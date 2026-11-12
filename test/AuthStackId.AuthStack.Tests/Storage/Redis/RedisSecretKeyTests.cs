using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Redis;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Tests.Storage.Redis;

/// <summary>StackExchange.Redis keeps the key of a failed command in <c>Exception.Data</c>, and a host
/// cannot switch that off, so a key that held a session id or a nonce would put a live secret in
/// whatever log sink writes that out. These tests run the stores against a real Redis and look at every
/// key and every member of the user's index.</summary>
public class RedisSecretKeyTests : IAsyncLifetime
{
    private const string UserId = "user-1";
    private const string SessionId = "session-secret-0123456789";
    private const string SuccessorId = "successor-secret-9876543210";
    private const string Nonce = "nonce-secret-0123456789";

    private RedisTestServer? _server;

    public async Task InitializeAsync() => _server = await RedisTestServer.ConnectAsync();

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    private RedisSessionStore NewSessionStore() =>
        new(_server!.Mux, _server.Options(), Options.Create(new AuthStackOptions { SessionIdleMinutes = 30 }));

    /// <summary>Every key under the test's prefix, and every member of the user's index.</summary>
    private async Task<List<string>> NamesAsync()
    {
        var names = (await _server!.KeysAsync()).Select(key => key.ToString()).ToList();
        var index = await _server.Database.SetMembersAsync($"{_server.KeyPrefix}user_sessions:{UserId}");
        names.AddRange(index.Select(member => member.ToString()));
        return names;
    }

    [SkippableFact]
    public async Task Session_keys_and_index_members_hold_the_hash_of_the_id_not_the_id()
    {
        var sut = NewSessionStore();
        await sut.CreateAsync(UserId, SessionId, "google", DateTimeOffset.UtcNow.ToString("O"));
        await sut.CreateAsync(UserId, SuccessorId, "google", DateTimeOffset.UtcNow.ToString("O"));
        Assert.True(await sut.MarkRotatedAsync(SessionId, SuccessorId));

        var names = await NamesAsync();

        Assert.NotEmpty(names);
        Assert.DoesNotContain(names, name => name.Contains(SessionId) || name.Contains(SuccessorId));
        Assert.Contains($"{_server!.KeyPrefix}session:{SecretKey.Of(SessionId)}", names);
        Assert.Contains(SecretKey.Of(SessionId), names);
    }

    [SkippableFact]
    public async Task Session_is_still_found_and_deleted_by_its_id()
    {
        var sut = NewSessionStore();
        await sut.CreateAsync(UserId, SessionId, "google", DateTimeOffset.UtcNow.ToString("O"));

        Assert.Equal(SessionId, (await sut.GetAsync(SessionId))!.SessionId);
        await sut.DeleteAsync(SessionId);

        Assert.Null(await sut.GetAsync(SessionId));
        Assert.Empty(await NamesAsync());
    }

    [SkippableFact]
    public async Task State_keys_hold_the_hash_of_the_nonce_not_the_nonce()
    {
        var sut = new RedisStateStore(_server!.Mux, _server.Options());
        await sut.SaveSignInAsync(Nonce, new CompletedSignIn(UserId, SessionId, null));
        await sut.TryMarkStateJtiConsumedAsync("jti-1");

        var names = (await _server.KeysAsync()).Select(key => key.ToString()).ToList();

        Assert.DoesNotContain(names, name => name.Contains(Nonce) || name.Contains(SessionId));
        Assert.Contains($"{_server.KeyPrefix}state:{SecretKey.Of(StateKeys.SignIn + Nonce)}", names);
        Assert.NotNull(await sut.TakeSignInAsync(Nonce));
        Assert.Null(await sut.TakeSignInAsync(Nonce));
    }
}
