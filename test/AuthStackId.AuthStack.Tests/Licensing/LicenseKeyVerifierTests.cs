using System.Buffers.Text;
using System.Text;
using AuthStackId.AuthStack.Licensing;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Licensing;

/// <summary>What a license key is, checked offline against the keys a build trusts.</summary>
public sealed class LicenseKeyVerifierTests : IDisposable
{
    // A whole second, so a key dated "now" is exactly now: 2027-01-15 08:00 UTC.
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    // The build's release day, a week before the clock.
    private static readonly ReleaseDate Released = new(new DateOnly(2027, 1, 8));

    private readonly LicenseTestKeys _keys = new LicenseTestKeys();

    public void Dispose() => _keys.Dispose();

    private LicenseKeyReport Check(string? key) => Check(key, Now);

    private LicenseKeyReport Check(string? key, DateTimeOffset now) => LicenseKeyVerifier.Check(key, _keys.Trusted, now, Released);

    [Fact]
    public void No_key_is_no_key()
    {
        Assert.Equal(LicenseKeyStatus.NoKey, Check(null).Status);
        Assert.Equal(LicenseKeyStatus.NoKey, Check("").Status);
        Assert.Equal(LicenseKeyStatus.NoKey, Check("  \n").Status);
    }

    [Fact]
    public void A_community_key_before_its_date_is_licensed_and_names_its_tier_and_date()
    {
        var expires = Now.AddDays(30);

        var report = Check(_keys.Mint("community", expires));

        Assert.Equal(LicenseKeyStatus.Licensed, report.Status);
        Assert.Equal("community", report.Tier);
        Assert.Equal(expires, report.Expires);
        Assert.Null(report.Covers);
    }

    [Fact]
    public void A_key_is_valid_until_the_second_it_is_dated()
    {
        Assert.Equal(LicenseKeyStatus.Licensed, Check(_keys.Mint(expires: Now)).Status);
        Assert.Equal(LicenseKeyStatus.Expired, Check(_keys.Mint(expires: Now.AddSeconds(-1))).Status);
    }

    [Fact]
    public void A_community_key_past_its_date_is_expired_and_still_names_its_tier()
    {
        var report = Check(_keys.Mint("community", Now.AddDays(-1)));

        Assert.Equal(LicenseKeyStatus.Expired, report.Status);
        Assert.Equal("community", report.Tier);
    }

    public static TheoryData<int> ClockDays => [-400, 0, 400, 4000];

    [Theory]
    [MemberData(nameof(ClockDays))]
    public void A_paid_key_covers_a_build_released_by_the_end_of_its_term_whatever_the_clock_says(int clockDays)
    {
        var term = Released.Start.AddDays(30);

        var report = Check(_keys.MintPaid(term, "enterprise"), Now.AddDays(clockDays));

        Assert.Equal(LicenseKeyStatus.Licensed, report.Status);
        Assert.Equal("enterprise", report.Tier);
        Assert.Equal(term, report.Covers);
        Assert.Null(report.Expires);
    }

    [Theory]
    [MemberData(nameof(ClockDays))]
    public void A_paid_key_on_a_build_released_after_its_term_is_released_after_term_whatever_the_clock_says(int clockDays)
    {
        var term = Released.Start.AddDays(-30);

        var report = Check(_keys.MintPaid(term), Now.AddDays(clockDays));

        Assert.Equal(LicenseKeyStatus.ReleasedAfterTerm, report.Status);
        Assert.Equal("professional", report.Tier);
        Assert.Equal(term, report.Covers);
        Assert.Equal(Released, report.Released);
    }

    [Fact]
    public void A_build_released_on_the_day_a_term_ends_is_one_of_its_versions()
    {
        Assert.Equal(LicenseKeyStatus.Licensed, Check(_keys.MintPaid(Released.Start)).Status);
        Assert.Equal(LicenseKeyStatus.Licensed, Check(_keys.MintPaid(Released.Start.AddHours(23))).Status);
        Assert.Equal(LicenseKeyStatus.ReleasedAfterTerm, Check(_keys.MintPaid(Released.Start.AddSeconds(-1))).Status);
    }

    [Fact]
    public void A_key_carrying_both_dates_is_held_to_both()
    {
        var both = new Dictionary<string, object>
        {
            ["product"] = LicenseKeyVerifier.Product,
            ["tier"] = "professional",
            ["exp"] = Now.AddDays(-1).ToUnixTimeSeconds(),
            ["term"] = Released.Start.AddDays(30).ToUnixTimeSeconds(),
            ["kid"] = _keys.KeyId,
        };

        Assert.Equal(LicenseKeyStatus.Expired, Check(_keys.Mint(both)).Status);
    }

    [Theory]
    [InlineData("community")]
    [InlineData("professional")]
    [InlineData("enterprise")]
    public void A_key_with_neither_date_is_malformed_not_perpetual(string tier)
    {
        // A portal that dropped the claim must not mint a key that never lapses, whatever its tier.
        Assert.Equal(LicenseKeyStatus.Malformed, Check(_keys.Mint(tier)).Status);
    }

    [Fact]
    public void A_key_for_another_product_is_refused_whatever_its_version()
    {
        var report = Check(_keys.Mint("professional", Now.AddDays(30), version: 7, product: "lpdf"));

        Assert.Equal(LicenseKeyStatus.WrongProduct, report.Status);
    }

    [Fact]
    public void A_key_for_another_major_version_is_a_version_mismatch()
    {
        var report = Check(_keys.Mint("community", Now.AddDays(30), version: LicenseKeyVerifier.MajorVersion + 1));

        Assert.Equal(LicenseKeyStatus.VersionMismatch, report.Status);
        Assert.Equal("community", report.Tier);
    }

    [Fact]
    public void A_key_signed_by_a_key_the_build_does_not_trust_is_an_unknown_key_with_no_claims()
    {
        using var stranger = new LicenseTestKeys();

        var report = Check(stranger.MintPaid(Released.Start.AddDays(30)));

        Assert.Equal(LicenseKeyStatus.UnknownKey, report.Status);
        Assert.Null(report.Tier);
    }

    [Fact]
    public void A_build_that_trusts_no_key_refuses_every_key_as_unknown()
    {
        var report = LicenseKeyVerifier.Check(_keys.MintPaid(Released.Start.AddDays(30)), TrustedLicenseKeys.FromHex(null), Now, Released);

        Assert.Equal(LicenseKeyStatus.UnknownKey, report.Status);
    }

    [Fact]
    public void A_payload_changed_after_signing_is_a_bad_signature_with_no_claims()
    {
        var original = _keys.Mint("community", Now.AddDays(30));
        var parts = original.Split('.');
        var payload = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0]));
        var raised = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payload.Replace("community", "enterprise")));

        var report = Check($"{raised}.{parts[1]}");

        Assert.Equal(LicenseKeyStatus.BadSignature, report.Status);
        Assert.Null(report.Tier);
    }

    [Fact]
    public void Either_of_two_trusted_keys_can_sign_a_license_key()
    {
        // Rotation: the new key is added to the build, and keys the old one signed keep working.
        using var next = new LicenseTestKeys();
        var both = new TrustedLicenseKeys([_keys.PublicKey, next.PublicKey]);

        var term = Released.Start.AddDays(30);

        Assert.Equal(LicenseKeyStatus.Licensed, LicenseKeyVerifier.Check(_keys.MintPaid(term), both, Now, Released).Status);
        Assert.Equal(LicenseKeyStatus.Licensed, LicenseKeyVerifier.Check(next.MintPaid(term), both, Now, Released).Status);
    }

    [Fact]
    public void Whitespace_around_a_key_is_ignored()
    {
        // A value read from an environment variable or a mounted file often ends in a newline.
        Assert.Equal(LicenseKeyStatus.Licensed, Check($"  {_keys.MintPaid(Released.Start.AddDays(30))}\n").Status);
    }

    [Theory]
    [InlineData("notadottoken")]
    [InlineData(".AAAA")]
    [InlineData("AAAA.")]
    [InlineData("!!!.!!!!")]
    public void A_key_that_is_not_two_base64url_parts_is_malformed(string key)
    {
        Assert.Equal(LicenseKeyStatus.Malformed, Check(key).Status);
    }

    [Fact]
    public void A_payload_that_is_not_a_json_object_is_malformed()
    {
        Assert.Equal(LicenseKeyStatus.Malformed, Check(_keys.Sign(Encoding.UTF8.GetBytes("not json"))).Status);
        Assert.Equal(LicenseKeyStatus.Malformed, Check(_keys.Sign(Encoding.UTF8.GetBytes("[1,2]"))).Status);
    }

    [Fact]
    public void A_signature_of_the_wrong_length_is_malformed()
    {
        var payload = Base64Url.EncodeToString(Encoding.UTF8.GetBytes($$"""{"kid":"{{_keys.KeyId}}"}"""));

        Assert.Equal(LicenseKeyStatus.Malformed, Check($"{payload}.{Base64Url.EncodeToString(new byte[10])}").Status);
    }

    [Theory]
    [InlineData("""{"product":"authstack","tier":"enterprise","v":1}""")]
    [InlineData("""{"product":"authstack","tier":"enterprise","v":1,"kid":"nothex!"}""")]
    [InlineData("""{"product":"authstack","tier":"enterprise","v":1,"kid":"abcd"}""")]
    [InlineData("""{"product":"authstack","tier":"enterprise","v":1,"kid":7}""")]
    public void A_key_with_no_usable_kid_is_malformed_whichever_keys_the_build_trusts(string payload)
    {
        var key = _keys.Sign(Encoding.UTF8.GetBytes(payload));

        Assert.Equal(LicenseKeyStatus.Malformed, Check(key).Status);
        Assert.Equal(LicenseKeyStatus.Malformed, LicenseKeyVerifier.Check(key, TrustedLicenseKeys.FromHex(null), Now, Released).Status);
    }

    [Theory]
    [InlineData("""{"product":"authstack","v":1,"exp":1900000000,"kid":"KID"}""")]
    [InlineData("""{"tier":"community","v":1,"exp":1900000000,"kid":"KID"}""")]
    [InlineData("""{"product":"authstack","tier":"community","v":"1","exp":1900000000,"kid":"KID"}""")]
    [InlineData("""{"product":"authstack","tier":"community","v":1,"exp":"soon","kid":"KID"}""")]
    [InlineData("""{"product":"authstack","tier":"community","v":1,"exp":99999999999999999,"kid":"KID"}""")]
    [InlineData("""{"product":"authstack","tier":"professional","term":"later","kid":"KID"}""")]
    [InlineData("""{"product":"authstack","tier":"professional","term":99999999999999999,"kid":"KID"}""")]
    public void A_signed_key_missing_a_claim_or_with_one_of_the_wrong_kind_is_malformed(string payload)
    {
        var key = _keys.Sign(Encoding.UTF8.GetBytes(payload.Replace("KID", _keys.KeyId)));

        Assert.Equal(LicenseKeyStatus.Malformed, Check(key).Status);
    }

    // The token the portal's signer must produce, byte for byte, from a fixed seed and fixed claims.
    // A signer and a verifier can each pass their own tests and still disagree about the envelope,
    // such as whether the signature covers the payload's Base64 text or its decoded bytes, and then no
    // key that is issued verifies. One token pinned on both sides makes either side's change fail the
    // other's build. The portal's AuthStack signer has to reproduce it.
    //
    // The seed is RFC 8032's test vector 1, so its public key is the one in the Lpdf engine's
    // golden token as well. The claims are written in the portal's order: a paid key, whose term ends
    // 2026-10-01 00:00 UTC, with no major version.
    private const string GoldenToken =
        "eyJwcm9kdWN0IjoiYXV0aHN0YWNrIiwiZm10IjoxLCJ0aWVyIjoicHJvZmVzc2lvbmFsIiwidGVybSI6MTc5MDgxMjgwMCwia2lkIjoiMjFmZTMxZGZhMTU0YTI2MSIsImxubyI6IkwtN0szTTlRIiwia25vIjozfQ."
        + "f1V_1qliR7C3Bi_QP2wrmBQgiX683zfWuw5X9KfjP-AYFyQubQA90zm6yOIW4lOtjcaKEYY552OJ7v1qoLGiDw";

    private const string GoldenPublicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    private static readonly DateTimeOffset GoldenTermEnds = DateTimeOffset.FromUnixTimeSeconds(1_790_812_800);

    [Fact]
    public void The_portals_golden_token_verifies_under_this_convention()
    {
        var trusted = TrustedLicenseKeys.FromHex(GoldenPublicKey);
        var onTheDayItEnds = new ReleaseDate(new DateOnly(2026, 10, 1));

        var report = LicenseKeyVerifier.Check(GoldenToken, trusted, Now, onTheDayItEnds);

        Assert.Equal(LicenseKeyStatus.Licensed, report.Status);
        Assert.Equal("professional", report.Tier);
        Assert.Equal(GoldenTermEnds, report.Covers);
        Assert.Null(report.Expires);
    }

    [Fact]
    public void The_portals_golden_token_does_not_cover_a_build_released_after_its_term()
    {
        var trusted = TrustedLicenseKeys.FromHex(GoldenPublicKey);
        var theDayAfter = new ReleaseDate(new DateOnly(2026, 10, 2));

        Assert.Equal(LicenseKeyStatus.ReleasedAfterTerm, LicenseKeyVerifier.Check(GoldenToken, trusted, Now, theDayAfter).Status);
    }

    [Fact]
    public void Trusted_keys_read_from_hex_leave_out_what_is_not_a_public_key()
    {
        var keys = TrustedLicenseKeys.FromHex($" nothex , abcd ,{GoldenPublicKey},");

        Assert.True(keys.TryGet(TrustedLicenseKeys.KeyId(Convert.FromHexString(GoldenPublicKey)), out _));
        Assert.False(keys.TryGet("0000000000000000", out _));
    }

    [Fact]
    public void A_key_id_is_the_first_eight_bytes_of_the_public_keys_hash()
    {
        // The fingerprint the portal puts in kid, and the one in Lpdf's golden token for the same key.
        Assert.Equal("21fe31dfa154a261", TrustedLicenseKeys.KeyId(Convert.FromHexString(GoldenPublicKey)));
    }

    [Fact]
    public void The_build_carries_its_release_date()
    {
        // The project always writes one: the day given to a release build, or the day it was built.
        Assert.True(ReleaseDate.FromAssembly().Day > new DateOnly(2026, 12, 1));
    }
}
