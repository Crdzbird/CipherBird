using System.Text.RegularExpressions;

namespace CipherBirdNet.Tests;

/// <summary>Every C# snippet in the package README is code the demo compiles and runs.</summary>
public sealed class ReadmeTests
{
    private static readonly string Docs = Path.Combine(AppContext.BaseDirectory, "docs");

    private static string Normalize(string code) => Regex.Replace(code, @"\s+", " ").Trim();

    private static bool IsUsingDirective(string line) => Regex.IsMatch(line.Trim(), @"^using [A-Za-z0-9_.]+;$");

    private static IEnumerable<string> Snippets()
    {
        var readme = File.ReadAllText(Path.Combine(Docs, "README.md"));
        return Regex.Matches(readme, @"```csharp\n(.*?)```", RegexOptions.Singleline).Select(m => m.Groups[1].Value);
    }

    [Fact]
    public void TheReadmeHasSnippets() => Assert.True(Snippets().Count() >= 8);

    [Fact]
    public void EverySnippetIsInTheDemo()
    {
        var demo = string.Join("\n", Directory.GetFiles(Path.Combine(Docs, "demo"), "*.cs", SearchOption.AllDirectories)
                                              .Select(File.ReadAllText));
        var normalizedDemo = Normalize(demo);
        foreach (var snippet in Snippets())
        {
            var lines = snippet.Split('\n');
            foreach (var directive in lines.Where(IsUsingDirective))
                Assert.Contains(directive.Trim(), demo);
            var body = Normalize(string.Join("\n", lines.Where(l => !IsUsingDirective(l))));
            Assert.True(normalizedDemo.Contains(body), $"README snippet not found in CipherBird.Demo:\n{snippet}");
        }
    }
}
