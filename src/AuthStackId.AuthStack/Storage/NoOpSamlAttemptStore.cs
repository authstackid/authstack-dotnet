namespace AuthStackId.AuthStack.Storage;

/// <summary>Default <see cref="IAuthStackSamlAttemptStore"/>, registered by AddAuthStack so the SAML routes
/// can call the interface whatever stores the app uses. A custom store set with no attempt store keeps
/// no record, and the log is what's left.</summary>
internal sealed class NoOpSamlAttemptStore : IAuthStackSamlAttemptStore
{
    private static readonly IReadOnlyList<SamlAttempt> Empty = [];

    public Task<int> NextSlotAsync(string provider, CancellationToken ct = default) => Task.FromResult(0);

    public Task WriteAsync(int slot, SamlAttempt attempt, CancellationToken ct = default) => Task.CompletedTask;

    public Task<bool> AnswerAsync(
        string provider, int slot, string attemptId, SamlAnswer answer, CancellationToken ct = default) =>
        Task.FromResult(false);

    public Task<SamlAttempt?> GetAsync(string provider, int slot, CancellationToken ct = default) =>
        Task.FromResult<SamlAttempt?>(null);

    public Task<IReadOnlyList<SamlAttempt>> ListAsync(string provider, CancellationToken ct = default) =>
        Task.FromResult(Empty);

    public Task DeleteAsync(string provider, CancellationToken ct = default) => Task.CompletedTask;
}
