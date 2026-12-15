namespace CipherBirdNet.Tests;

/// <summary>Runs the demo's examples in process, so dotnet test covers them too.</summary>
public sealed class DemoTests : EngineTest
{
    [Fact]
    public void EveryExampleRuns()
    {
        var output = new StringWriter();
        var previous = Console.Out;
        Console.SetOut(output);
        try
        {
            foreach (var (_, example) in CipherBirdNet.Demo.Examples.All) example();
        }
        finally { Console.SetOut(previous); }
        Assert.Contains("attack at dawn", output.ToString());
        Assert.DoesNotContain("False", output.ToString());
    }
}
