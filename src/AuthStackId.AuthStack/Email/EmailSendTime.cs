namespace AuthStackId.AuthStack.Email;

/// <summary>How long building and sending one kind of sign-in email takes, as a moving average. An
/// address that gets no email, a locked account's, waits that long before it is answered, so the
/// response time doesn't tell a caller which addresses belong to locked accounts.</summary>
internal sealed class EmailSendTime
{
    // Each send moves the average a fifth of the way to its own time: recent sends count most, and one
    // slow send, such as the first over a cold connection, doesn't set the wait for long.
    private const double Weight = 0.2;

    /// <summary>What a send is taken to cost until one is measured: about one SMTP or SES call. Each
    /// instance of the app starts from it, a fresh AWS Lambda instance included.</summary>
    internal static readonly TimeSpan Default = TimeSpan.FromMilliseconds(500);

    private readonly Lock _lock = new();
    private TimeSpan? _average;

    /// <summary>How long a send is expected to take: the moving average, or <see cref="Default"/>
    /// before any send is measured.</summary>
    public TimeSpan Expected
    {
        get
        {
            lock (_lock)
                return _average ?? Default;
        }
    }

    /// <summary>Takes in how long one send took, from the start of building the email to the end of
    /// sending it. A failed send counts too: its caller waited that long all the same.</summary>
    public void Record(TimeSpan took)
    {
        lock (_lock)
            _average = _average is { } average ? average + (took - average) * Weight : took;
    }

    /// <summary>Waits as long as a send is expected to take, for an address that gets no email.</summary>
    public Task WaitAsync(CancellationToken ct = default) => Task.Delay(Expected, ct);
}
