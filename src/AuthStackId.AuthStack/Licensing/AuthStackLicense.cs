using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>What the app's license key makes of this AuthStack: checked once, at startup, with a
/// warning in the log when it is missing, invalid or expired, and answering
/// <see cref="State"/> for every response after that.</summary>
/// <remarks>
/// A license issue never causes an auth outage: the check only decides what the header says, and
/// nothing here refuses a request or stops the app from starting. The signature is verified once. A
/// Community key's date is compared with the clock on each answer, so a key that runs out while the
/// app is up starts reporting <c>expired</c> without a restart, and says so in the log once. A paid
/// key's term is compared with this build's release date, which never changes, so its answer is the
/// one given at startup: a running deployment never stops, and setting the clock back gains nothing.
/// </remarks>
internal sealed class AuthStackLicense
{
    private readonly LicenseKeyReport _report;
    private readonly TimeProvider _time;
    private readonly ILogger<AuthStackLicense> _logger;
    private int _expiryLogged;

    /// <summary>Checks <c>AuthStack:LicenseKey</c> and logs what is wrong with it, if anything.</summary>
    /// <param name="options">The app's AuthStack settings.</param>
    /// <param name="trusted">The signing keys this build trusts.</param>
    /// <param name="released">This build's release date, which a paid key's term is compared with.</param>
    /// <param name="time">The clock a Community key's date is compared with.</param>
    /// <param name="logger">Where the warning goes.</param>
    public AuthStackLicense(
        IOptions<AuthStackOptions> options,
        TrustedLicenseKeys trusted,
        ReleaseDate released,
        TimeProvider time,
        ILogger<AuthStackLicense> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(trusted);

        _time = time;
        _logger = logger;
        _report = LicenseKeyVerifier.Check(options.Value.LicenseKey, trusted, time.GetUtcNow(), released);

        // Never the key itself: it is the customer's credential, and a log is read by more people
        // than the config is.
        if (_report.Warning is { } warning)
            _logger.LogWarning("AuthStack license: {Warning}", warning);
    }

    /// <summary>The state to report now.</summary>
    public LicenseState State
    {
        get
        {
            switch (_report.Status)
            {
                case LicenseKeyStatus.Licensed when _report.Expires is { } expires && _time.GetUtcNow() > expires:
                    LogExpiryOnce(expires);
                    return LicenseState.Expired;
                case LicenseKeyStatus.Licensed:
                    return LicenseState.Ok;
                case LicenseKeyStatus.Expired:
                    return LicenseState.Expired;
                // A paid key on a build released after its term among them: it never expires, and
                // works on the versions released by then.
                default:
                    return LicenseState.Unregistered;
            }
        }
    }

    /// <summary>The value of the <c>X-AuthStack</c> header now: <c>ok</c>, <c>unregistered</c> or
    /// <c>expired</c>.</summary>
    public string HeaderValue => State switch
    {
        LicenseState.Ok => "ok",
        LicenseState.Expired => "expired",
        _ => "unregistered",
    };

    private void LogExpiryOnce(DateTimeOffset expires)
    {
        if (Interlocked.Exchange(ref _expiryLogged, 1) == 0)
            _logger.LogWarning(
                "AuthStack license: {Warning}",
                new LicenseKeyReport(LicenseKeyStatus.Expired, _report.Tier, expires).Warning);
    }
}
