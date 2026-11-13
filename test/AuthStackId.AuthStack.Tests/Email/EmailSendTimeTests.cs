using AuthStackId.AuthStack.Email;

namespace AuthStackId.AuthStack.Tests.Email;

public class EmailSendTimeTests
{
    [Fact]
    public void Before_any_send_the_expected_time_is_the_default()
    {
        Assert.Equal(EmailSendTime.Default, new EmailSendTime().Expected);
    }

    [Fact]
    public void The_first_send_sets_the_expected_time()
    {
        var sendTime = new EmailSendTime();

        sendTime.Record(TimeSpan.FromMilliseconds(120));

        Assert.Equal(TimeSpan.FromMilliseconds(120), sendTime.Expected);
    }

    [Fact]
    public void Each_later_send_moves_the_expected_time_a_fifth_of_the_way_to_its_own()
    {
        var sendTime = new EmailSendTime();
        sendTime.Record(TimeSpan.FromMilliseconds(100));

        sendTime.Record(TimeSpan.FromMilliseconds(600));

        Assert.Equal(TimeSpan.FromMilliseconds(200), sendTime.Expected);
    }
}
