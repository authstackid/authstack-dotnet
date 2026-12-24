namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Puts two requests' store writes where a race needs them, however slow the machine: the
/// first <c>letThrough</c> writes go through, the ones after them wait until two are waiting, one from
/// each request, and from then on every write goes at once. With none let through, two requests sent
/// together have both read before either one's first write lands. With one, a request sent once
/// <see cref="LetThroughLanded"/> completes reads what that write left, and the first request's next
/// write lands only after it. A fixed delay between the requests found these moments only on a quick
/// machine.</summary>
internal sealed class WriteHold
{
    // Long enough for a busy machine to bring the second request to its write, short enough that a
    // request that never writes again fails the test instead of hanging the run.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

    private readonly int _letThrough;
    private readonly TaskCompletionSource _letThroughLanded = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _writes;
    private int _landed;

    /// <param name="letThrough">How many writes go through before the hold starts.</param>
    public WriteHold(int letThrough)
    {
        _letThrough = letThrough;
        if (letThrough == 0)
            _letThroughLanded.TrySetResult();
    }

    /// <summary>Completes once every write let through has reached the store, or failed.</summary>
    public Task LetThroughLanded => _letThroughLanded.Task;

    /// <summary>Makes <paramref name="write"/> when its turn comes, and returns what it returns.</summary>
    public async Task<T> PassAsync<T>(Func<Task<T>> write)
    {
        var turn = Interlocked.Increment(ref _writes);
        if (turn <= _letThrough)
        {
            try
            {
                return await write();
            }
            finally
            {
                if (Interlocked.Increment(ref _landed) == _letThrough)
                    _letThroughLanded.TrySetResult();
            }
        }

        if (turn == _letThrough + 2)
            _released.TrySetResult();

        // A write that waits out the limit goes anyway: the test's own checks then say what went wrong.
        await Task.WhenAny(_released.Task, Task.Delay(Limit));
        return await write();
    }
}
