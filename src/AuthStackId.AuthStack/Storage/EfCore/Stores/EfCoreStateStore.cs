using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Storage.EfCore.Stores;

/// <summary>The five kinds of state in one table, each under its own key prefix (<see cref="StateKeys"/>),
/// with the columns its kind uses.</summary>
internal class EfCoreStateStore(IDbContextFactory<AuthStackDbContext> factory) : IAuthStackStateStore
{
    private const int StateTtlMinutes = 10;
    private const int JtiTtlMinutes = 5; // the state token's lifetime

    public Task SaveCodeVerifierAsync(string stateId, string codeVerifier) =>
        AddAsync(new StateRow { StateToken = StateKeys.CodeVerifier + stateId, CodeVerifier = codeVerifier });

    public async Task<string?> TakeCodeVerifierAsync(string stateId) =>
        (await TakeAsync(StateKeys.CodeVerifier + stateId))?.CodeVerifier;

    public Task SaveSamlRequestAsync(string requestId, PendingSamlRequest request) =>
        AddAsync(new StateRow
        {
            StateToken = StateKeys.SamlRequest + requestId,
            Provider = request.Provider,
            CsrfHash = request.CsrfHash,
        });

    public async Task<PendingSamlRequest?> TakeSamlRequestAsync(string requestId) =>
        await TakeAsync(StateKeys.SamlRequest + requestId) is { Provider: { } provider, CsrfHash: { } csrfHash }
            ? new PendingSamlRequest(provider, csrfHash)
            : null;

    public Task SaveSignInAsync(string key, CompletedSignIn signIn) =>
        AddAsync(SignInRow(StateKeys.SignIn + key, signIn));

    public async Task<CompletedSignIn?> TakeSignInAsync(string key) =>
        ToSignIn(await TakeAsync(StateKeys.SignIn + key));

    public Task SaveExtensionSignInAsync(string key, CompletedSignIn signIn) =>
        AddAsync(SignInRow(StateKeys.ExtensionSignIn + key, signIn));

    public async Task<CompletedSignIn?> TakeExtensionSignInAsync(string key) =>
        ToSignIn(await TakeAsync(StateKeys.ExtensionSignIn + key));

    public Task SaveRegistrationAsync(string key, PendingRegistration registration) =>
        AddAsync(new StateRow
        {
            StateToken = StateKeys.Registration + key,
            Provider = registration.Provider,
            Email = registration.Identity.Email,
            Name = registration.Identity.Name,
            Subject = registration.Identity.Subject,
            VerifiedBy = EmailVerificationText.ToText(registration.Identity.VerifiedBy),
            IsEmailRevealed = registration.IsEmailRevealed,
        });

    public async Task<PendingRegistration?> GetRegistrationAsync(string key)
    {
        var storedKey = StateKeys.Registration + key;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.States
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.StateToken == storedKey && s.ExpiresAt > now);
        return ToRegistration(row);
    }

    public async Task MarkEmailRevealedAsync(string key)
    {
        var storedKey = StateKeys.Registration + key;
        await using var ctx = factory.CreateDbContext();
        await ctx.States
            .Where(s => s.StateToken == storedKey)
            .ExecuteUpdateAsync(s => s.SetProperty(e => e.IsEmailRevealed, true));
    }

    public async Task<PendingRegistration?> TakeRegistrationAsync(string key) =>
        ToRegistration(await TakeAsync(StateKeys.Registration + key));

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        await using var ctx = factory.CreateDbContext();
        ctx.JtiNonces.Add(new JtiNonceRow
        {
            Jti = jti,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(JtiTtlMinutes).ToUnixTimeSeconds()
        });
        try
        {
            await ctx.SaveChangesAsync();
            return true;
        }
        catch (DbUpdateException ex) when (UniqueConstraint.IsViolation(ex))
        {
            return false;
        }
    }

    private async Task AddAsync(StateRow row)
    {
        var now = DateTimeOffset.UtcNow;
        row.ExpiresAt = now.AddMinutes(StateTtlMinutes).ToUnixTimeSeconds();
        row.CreatedAt = now.ToString("O");

        await using var ctx = factory.CreateDbContext();
        ctx.States.Add(row);
        await ctx.SaveChangesAsync();
    }

    private async Task<StateRow?> TakeAsync(string storedKey)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await using var ctx = factory.CreateDbContext();
        var row = await ctx.States
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.StateToken == storedKey && s.ExpiresAt > now);
        if (row is null) return null;

        // Several callers can read the row; the delete decides which of them gets it. The database
        // serialises the deletes, so exactly one of them removes the row and sees a count of 1.
        var deleted = await ctx.States.Where(s => s.StateToken == storedKey).ExecuteDeleteAsync();
        return deleted == 1 ? row : null;
    }

    private static StateRow SignInRow(string storedKey, CompletedSignIn signIn) => new()
    {
        StateToken = storedKey,
        UserId = signIn.UserId,
        SessionId = signIn.SessionId,
        RedirectUrl = signIn.RedirectUrl,
    };

    private static CompletedSignIn? ToSignIn(StateRow? row) =>
        row is { UserId: { } userId, SessionId: { } sessionId } ? new CompletedSignIn(userId, sessionId, row.RedirectUrl) : null;

    private static PendingRegistration? ToRegistration(StateRow? row) =>
        row is { Provider: { } provider, Email: { } email, Name: { } name, Subject: { } subject }
        && EmailVerificationText.FromText(row.VerifiedBy) is { } verifiedBy
            ? new PendingRegistration(provider, new AuthStackUserInfo(email, name, verifiedBy, subject), row.IsEmailRevealed)
            : null;
}
