using System.Globalization;
using AuthStackId.AuthStack.Licensing;

namespace AuthStackId.AuthStack.Tests.Licensing;

/// <summary>What the startup warning about a license key says.</summary>
public sealed class LicenseKeyReportTests
{
    private static readonly DateTimeOffset Day = new(2027, 1, 7, 0, 0, 0, TimeSpan.Zero);

    // th-TH counts years in the Thai Buddhist calendar, where 2027 is 2570.
    [Theory]
    [InlineData("th-TH")]
    [InlineData("en-US")]
    public void The_warnings_name_their_days_in_the_same_form_whatever_the_servers_culture(string culture)
    {
        var expired = new LicenseKeyReport(LicenseKeyStatus.Expired, "community", Expires: Day);
        var afterTerm = new LicenseKeyReport(
            LicenseKeyStatus.ReleasedAfterTerm, "professional", Covers: Day, Released: new ReleaseDate(new DateOnly(2027, 1, 8)));

        var before = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = new CultureInfo(culture);
        try
        {
            Assert.Contains("expired on 2027-01-07,", expired.Warning);
            Assert.Contains("released by 2027-01-07,", afterTerm.Warning);
            Assert.Contains("released on 2027-01-08,", afterTerm.Warning);
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }
}
