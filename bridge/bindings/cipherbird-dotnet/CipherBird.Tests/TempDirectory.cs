namespace CipherBirdNet.Tests;

/// <summary>A scratch directory removed on dispose.</summary>
public sealed class TempDirectory : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("cipherbird_net_");

    /// <summary>A path inside the directory.</summary>
    public string File(string name) => Path.Combine(_dir.FullName, name);

    /// <summary>Deletes the directory and its files.</summary>
    public void Dispose() => _dir.Delete(true);
}
