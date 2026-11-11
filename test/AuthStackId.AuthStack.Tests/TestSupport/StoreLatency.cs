namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>How long a call takes to reach a store, reads and writes apart. A real store answers a
/// read faster than it commits a write, and the races these tests chase need exactly that: a second
/// request that reads while the first one's write is still on its way. With the stores' own
/// synchronous in-memory speed there is no such moment, which is why the concurrency tests never
/// saw them.</summary>
internal readonly record struct StoreLatency(TimeSpan Read, TimeSpan Write)
{
    public static StoreLatency None { get; } = new(TimeSpan.Zero, TimeSpan.Zero);

    public Task BeforeReadAsync() => Read > TimeSpan.Zero ? Task.Delay(Read) : Task.CompletedTask;

    public Task BeforeWriteAsync() => Write > TimeSpan.Zero ? Task.Delay(Write) : Task.CompletedTask;
}
