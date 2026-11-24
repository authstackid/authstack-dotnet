namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class PasskeyChallengeRow
{
    public string ChallengeId { get; set; } = "";
    public string Challenge { get; set; } = "";
    public string? UserId { get; set; }
    public long ExpiresAt { get; set; }
}
