namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Puts a request between another request's first two writes, however slow the machine: the
/// first write goes through, the one after it waits until a third comes, and from then on every write
/// goes at once. A test sends the second request once <see cref="FirstWriteLandedAsync"/> completes,
/// so it reads what the first write left; the first request's next write then waits for the second to
/// come to a write of its own, so the second has read before that write lands. A fixed delay before the
/// second request found that moment only on a quick machine.</summary>
internal sealed class WriteHold
{
    // Long enough for a busy machine to bring the second request to its write, short enough that a
    // request that never writes again fails the test instead of hanging the run.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

    private readonly TaskCompletionSource _firstLanded = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _writes;

    /// <summary>Completes once the first write has reached the store, or fails after the limit.</summary>
    public Task FirstWriteLandedAsync() => _firstLanded.Task.WaitAsync(Limit);

    /// <summary>Makes <paramref name="write"/> when its turn comes, and returns what it returns.</summary>
    public async Task<T> PassAsync<T>(Func<Task<T>> write)
    {
        var turn = Interlocked.Increment(ref _writes);
        if (turn == 1)
        {
            var result = await write();
            _firstLanded.TrySetResult();
            return result;
        }

        if (turn == 3)
            _released.TrySetResult();

        // A write that waits out the limit goes anyway: the test's own checks then say what went wrong.
        await Task.WhenAny(_released.Task, Task.Delay(Limit));
        return await write();
    }
}
