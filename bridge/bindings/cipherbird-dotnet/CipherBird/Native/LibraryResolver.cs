using System.Reflection;
using System.Runtime.InteropServices;

namespace CipherBirdNet.Native;

/// <summary>
/// Finds the engine: the file CIPHERBIRD_LIBRARY names, else the one under
/// the application's runtimes/&lt;rid&gt;/native/ folder, else the runtime's
/// own search (deps.json for a NuGet install).
/// </summary>
internal static class LibraryResolver
{
    internal const string LibraryName = "cipherbird";

    internal static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (name != LibraryName) return IntPtr.Zero;
        string? overridePath = Environment.GetEnvironmentVariable("CIPHERBIRD_LIBRARY");
        if (!string.IsNullOrEmpty(overridePath)) return NativeLibrary.Load(overridePath);
        string? bundled = BundledPath();
        if (bundled is not null && File.Exists(bundled)) return NativeLibrary.Load(bundled);
        return IntPtr.Zero;
    }

    private static string? BundledPath()
    {
        string? os = OperatingSystem.IsMacOS() ? "osx"
            : OperatingSystem.IsLinux() ? "linux"
            : OperatingSystem.IsWindows() ? "win"
            : null;
        string? arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => null,
        };
        if (os is null || arch is null) return null;
        string file = os switch
        {
            "osx" => "libcipherbird.dylib",
            "win" => "cipherbird.dll",
            _ => "libcipherbird.so",
        };
        return Path.Combine(AppContext.BaseDirectory, "runtimes", $"{os}-{arch}", "native", file);
    }
}
