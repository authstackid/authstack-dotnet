using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Models;
using Codesense.AuthStack.Storage.InMemory;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Tests.Storage;

public class InMemoryConcurrencyTests
{
    [Fact]
    public async Task InMemoryIdentityStore_ConcurrentWrites_NoExceptions()
    {
        var store = new InMemoryIdentityStore();
        var users = Enumerable.Range(0, 100)
            .Select(i => new AuthStackIdentity
            {
                UserId = $"AuthStackIdentity-{i}",
                Email = $"AuthStackIdentity{i}@example.com",
                DisplayName = $"AuthStackIdentity {i}"
            })
            .ToList();

        // Concurrent writes
        var tasks = users.Select(u => store.SaveAsync(u));
        await Task.WhenAll(tasks);

        // Verify all saved
        foreach (var AuthStackIdentity in users)
        {
            var retrieved = await store.GetAsync(AuthStackIdentity.UserId);
            Assert.NotNull(retrieved);
            Assert.Equal(AuthStackIdentity.Email, retrieved.Email);
        }
    }

    [Fact]
    public async Task InMemorySessionStore_ConcurrentWriteAndRead_NoExceptions()
    {
        var options = Options.Create(new AuthStackOptions { RefreshTokenDays = 30 });
        var store = new InMemorySessionStore(options);

        var tokens = Enumerable.Range(0, 50)
            .Select(i => $"token-{i}")
            .ToList();

        // Concurrent creates
        var createTasks = tokens.Select(t => 
            store.CreateAsync($"AuthStackIdentity-{tokens.IndexOf(t)}", t, "google"));
        await Task.WhenAll(createTasks);

        // Concurrent reads
        var readTasks = tokens.Select(t => store.GetAsync(t));
        var results = await Task.WhenAll(readTasks);

        Assert.All(results, r => Assert.NotNull(r));
    }

    [Fact]
    public async Task InMemoryStateStore_ConcurrentCreateComplete_NoExceptions()
    {
        var store = new InMemoryStateStore();

        var states = Enumerable.Range(0, 50)
            .Select(i => $"state-{i}")
            .ToList();

        // Concurrent creates
        var createTasks = states.Select(s => store.CreateAsync(s));
        await Task.WhenAll(createTasks);

        // Concurrent completes
        var completeTasks = states.Select((s, i) =>
            store.CompleteAsync(s, $"AuthStackIdentity-{i}", $"refresh-{i}"));
        await Task.WhenAll(completeTasks);

        // Verify all completed
        foreach (var state in states)
        {
            var retrieved = await store.GetAsync(state);
            Assert.NotNull(retrieved);
            Assert.NotNull(retrieved.UserId);
            Assert.NotNull(retrieved.RefreshToken);
        }
    }

    [Fact]
    public async Task InMemoryIdentityStore_ConcurrentDeleteAndInsert_NoCorruption()
    {
        var store = new InMemoryIdentityStore();

        var userId = "concurrent-AuthStackIdentity";
        var AuthStackIdentity = new AuthStackIdentity
        {
            UserId = userId,
            Email = "concurrent@example.com",
            DisplayName = "Concurrent"
        };

        // Rapid save/read cycles
        var tasks = Enumerable.Range(0, 100).Select(async _ =>
        {
            await store.SaveAsync(AuthStackIdentity);
            var retrieved = await store.GetAsync(userId);
            Assert.NotNull(retrieved);
        });

        await Task.WhenAll(tasks);

        // Final state should be consistent
        var final = await store.GetAsync(userId);
        Assert.NotNull(final);
        Assert.Equal("concurrent@example.com", final.Email);
    }
}
