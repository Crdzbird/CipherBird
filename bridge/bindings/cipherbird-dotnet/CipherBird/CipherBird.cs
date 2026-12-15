using System.Runtime.InteropServices;
using CipherBirdNet.Native;

namespace CipherBirdNet;

/// <summary>
/// The CipherBird engine: hashing, key derivation, authenticated encryption,
/// signatures, key agreement, post-quantum and hybrid algorithms and
/// composable <see cref="Recipe"/> envelopes, through P/Invoke.
/// </summary>
/// <remarks>
/// <para>Call <see cref="Init"/> once before anything else. Every method is
/// safe to call from many threads at once after that.</para>
/// <para>Byte inputs are <see cref="ReadOnlySpan{T}"/> of <see cref="byte"/>,
/// so a <c>byte[]</c>, a slice, a <c>stackalloc</c> buffer or a <c>"text"u8</c>
/// literal all work. Every result is a new array the caller owns.</para>
/// <para>A failure throws <see cref="CipherBirdException"/>, whose
/// <see cref="CipherBirdException.Status"/> says what went wrong. A method
/// that returns <see cref="bool"/> (the verifications) answers false for a
/// check that does not hold or a malformed argument, and throws only when
/// the check could not be made.</para>
/// <para>The engine is found through the CIPHERBIRD_LIBRARY environment
/// variable when it is set, else under the application's
/// runtimes/&lt;rid&gt;/native/ folder, where the NuGet package puts it.</para>
/// </remarks>
public static partial class CipherBird
{
    /// <summary>The C ABI major version this binding speaks.</summary>
    public const int AbiMajor = 4;

    /// <summary>
    /// Loads and initializes the engine. Call it once before any other
    /// method; calling it again is harmless.
    /// </summary>
    /// <exception cref="CipherBirdException">
    /// The engine could not initialize its random source
    /// (<see cref="CipherBirdStatus.Failed"/>), or it speaks another C ABI
    /// major version than <see cref="AbiMajor"/>
    /// (<see cref="CipherBirdStatus.Unavailable"/>).
    /// </exception>
    /// <exception cref="DllNotFoundException">No engine was found for this platform.</exception>
    public static void Init()
    {
        uint abi = NativeMethods.cipherbird_abi_version();
        if (abi >> 16 != AbiMajor)
            throw new CipherBirdException(CipherBirdStatus.Unavailable,
                $"cipherbird: the engine speaks C ABI {abi >> 16}.{abi & 0xFFFF}; this package needs ABI {AbiMajor}");
        Interop.Check(NativeMethods.cipherbird_init());
    }

    /// <summary>The engine version, such as "4.0.0".</summary>
    /// <returns>MAJOR.MINOR.PATCH of the loaded engine.</returns>
    public static string Version() => Marshal.PtrToStringUTF8(NativeMethods.cipherbird_version()) ?? "";

    /// <summary>The engine's C ABI version: the major in the high 16 bits, the minor in the low 16.</summary>
    /// <returns>The packed ABI version.</returns>
    public static uint AbiVersion() => NativeMethods.cipherbird_abi_version();

    /// <summary>The algorithm families the loaded engine was built with.</summary>
    /// <returns>The CIPHERBIRD_FEATURE_* bits as flags.</returns>
    public static EngineFeature Features() => (EngineFeature)NativeMethods.cipherbird_features();

    /// <summary>Whether the loaded engine has every family in <paramref name="feature"/>.</summary>
    /// <param name="feature">One family, or several combined with |.</param>
    /// <returns>True when all of them are present.</returns>
    public static bool Has(EngineFeature feature) => (Features() & feature) == feature;
}
