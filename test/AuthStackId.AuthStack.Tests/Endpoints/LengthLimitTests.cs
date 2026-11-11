using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.EfCore.Entities;
using AuthStackId.AuthStack.Tests.Storage.EfCore;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The longest names and lock reasons the library keeps, which are the EF Core column sizes.
/// Longer ones were a 500 from the database on that store and kept whole on the others.</summary>
public class LengthLimitTests
{
    [Fact]
    public void The_limits_are_the_sizes_of_the_EF_Core_columns()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        using var _ = connection;
        using var context = factory.CreateDbContext();
        var user = context.Model.FindEntityType(typeof(UserRow))!;

        Assert.Equal(AuthStackLimits.NameLength, user.FindProperty(nameof(UserRow.Name))!.GetMaxLength());
        Assert.Equal(AuthStackLimits.LockReasonLength, user.FindProperty(nameof(UserRow.LockReason))!.GetMaxLength());
    }

    [Theory]
    [InlineData("short", 10, "short")]
    [InlineData("exactly10!", 10, "exactly10!")]
    [InlineData("eleven char", 10, "eleven cha")]
    public void Clamp_cuts_to_the_limit(string value, int max, string expected)
    {
        Assert.Equal(expected, AuthStackLimits.Clamp(value, max));
    }

    [Fact]
    public void Clamp_does_not_cut_a_surrogate_pair_in_two()
    {
        // Nine letters and then a character outside the BMP, which is two code units.
        var value = new string('a', 9) + "\U0001F600";

        var clamped = AuthStackLimits.Clamp(value, 10);

        Assert.Equal(new string('a', 9), clamped);
    }

    private static async Task<(string Nonce, JsonElement Pending)> PendingRegistrationAsync(TestWebApp web)
    {
        var state = web.CreateTestState();
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}", HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);
        var exchange = await web.ExchangeAsync(nonce);
        exchange.EnsureSuccessStatusCode();
        return (nonce, await exchange.Content.ReadFromJsonAsync<JsonElement>());
    }

    [Fact]
    public async Task Register_refuses_a_name_longer_than_the_limit_without_spending_the_state()
    {
        await using var web = await TestWebApp.CreateAsync();
        var (nonce, _) = await PendingRegistrationAsync(web);

        var tooLong = await web.Client.PostAsJsonAsync("/authstack/register",
            new { state = nonce, name = new string('n', AuthStackLimits.NameLength + 1) });

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, tooLong.StatusCode);
        var body = await tooLong.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("validation_error", body.GetProperty("error").GetString());

        var justRight = await web.Client.PostAsJsonAsync("/authstack/register",
            new { state = nonce, name = new string('n', AuthStackLimits.NameLength) });
        justRight.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task A_name_a_provider_sends_is_cut_to_the_limit()
    {
        await using var web = await TestWebApp.CreateAsync();
        web.Provider.UserInfo = new AuthStackUserInfo(
            "long@example.com", new string('p', 5000), EmailVerification.VerifiedClaim, "subject-1");

        var (_, pending) = await PendingRegistrationAsync(web);

        Assert.Equal("registration_required", pending.GetProperty("status").GetString());
        Assert.Equal(AuthStackLimits.NameLength, pending.GetProperty("name").GetString()!.Length);
    }

    [Fact]
    public async Task A_lock_reason_longer_than_the_limit_is_cut_not_refused()
    {
        await using var web = await TestWebApp.CreateAsync();
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = "u1", Email = "u1@example.com", Name = "U One",
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"), LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
        });

        var result = await scope.ServiceProvider.GetRequiredService<IAuthStackUserAdmin>()
            .LockAsync("u1", "admin-1", new string('r', 2000));

        Assert.Equal(UserAdminResult.Success, result);
        var locked = await users.GetAsync("u1");
        Assert.Equal(AuthStackLimits.LockReasonLength, locked!.LockReason!.Length);
    }
}
