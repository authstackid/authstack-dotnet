namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Tests that compare response times run on their own, after the rest of the suite: run
/// beside it, they would share the machine with it, and its load would skew the times.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public class TimingCollection
{
    public const string Name = "Response times";
}
