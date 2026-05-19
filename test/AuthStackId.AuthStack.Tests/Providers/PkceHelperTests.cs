using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Providers.Oidc;

namespace AuthStackId.AuthStack.Tests.Providers;

public class PkceHelperTests
{
    [Fact]
    public void Generate_ReturnsNonEmptyPair()
    {
        var (verifier, challenge) = PkceHelper.Generate();

        Assert.NotEmpty(verifier);
        Assert.NotEmpty(challenge);
    }

    [Fact]
    public void Generate_VerifierIsUrlSafe()
    {
        var (verifier, _) = PkceHelper.Generate();

        Assert.DoesNotContain("+", verifier);
        Assert.DoesNotContain("/", verifier);
        Assert.DoesNotContain("=", verifier);
    }

    [Fact]
    public void Generate_ChallengeIsUrlSafe()
    {
        var (_, challenge) = PkceHelper.Generate();

        Assert.DoesNotContain("+", challenge);
        Assert.DoesNotContain("/", challenge);
        Assert.DoesNotContain("=", challenge);
    }

    [Fact]
    public void Generate_ChallengeMatchesS256OfVerifier()
    {
        var (verifier, challenge) = PkceHelper.Generate();

        var hashBytes       = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var expectedChallenge = Convert.ToBase64String(hashBytes)
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        Assert.Equal(expectedChallenge, challenge);
    }

    [Fact]
    public void Generate_ProducesUniqueVerifiersEachCall()
    {
        var (v1, _) = PkceHelper.Generate();
        var (v2, _) = PkceHelper.Generate();

        Assert.NotEqual(v1, v2);
    }
}
