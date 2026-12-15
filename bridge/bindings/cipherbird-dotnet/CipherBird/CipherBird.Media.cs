using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>
    /// A 32-byte key derived from the contents of a media file, the same on
    /// any machine: "the file is the key". Nothing is stored; whoever has an
    /// identical copy of the file has the key, so keep the file secret.
    /// </summary>
    /// <param name="path">A media file (image, audio or video) the engine can read.</param>
    /// <returns>The 32-byte key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="path"/> is null.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Io"/> when the file cannot be read; another status when it is not usable media.</exception>
    public static byte[] KeyFromFileDeterministic(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        Interop.Check(NativeMethods.cipherbird_entropy_from_file_deterministic(path, out var handle));
        try { return Interop.Take(NativeMethods.cipherbird_entropy_symmetric_key(handle, out var o), o); }
        finally { NativeMethods.cipherbird_entropy_free(handle); }
    }

    /// <summary>
    /// Hides <paramref name="payload"/> inside a copy of a media file. This
    /// conceals; it does not encrypt, so hide an encrypted envelope (see
    /// <see cref="Recipe.SealIntoCarrier"/>).
    /// </summary>
    /// <param name="coverPath">The carrier file; its extension selects the format (ppm, png, bmp, wav and others).</param>
    /// <param name="payload">The bytes to hide.</param>
    /// <param name="outputPath">Where to write the carrier with the payload.</param>
    /// <exception cref="ArgumentNullException">A path is null.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Io"/> for a file that cannot be read or written; <see cref="CipherBirdStatus.Limit"/> when the payload does not fit.</exception>
    public static unsafe void StegoEmbed(string coverPath, ReadOnlySpan<byte> payload, string outputPath)
    {
        ArgumentNullException.ThrowIfNull(coverPath);
        ArgumentNullException.ThrowIfNull(outputPath);
        fixed (byte* p = payload)
            Interop.Check(NativeMethods.cipherbird_stego_embed(coverPath, p, (nuint)payload.Length, outputPath));
    }

    /// <summary>Recovers a payload hidden by <see cref="StegoEmbed"/>.</summary>
    /// <param name="stegoPath">The carrier file written by <see cref="StegoEmbed"/>.</param>
    /// <returns>The hidden bytes.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="stegoPath"/> is null.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Io"/> when the file cannot be read; another status when it holds no payload.</exception>
    public static byte[] StegoExtract(string stegoPath)
    {
        ArgumentNullException.ThrowIfNull(stegoPath);
        return Interop.Take(NativeMethods.cipherbird_stego_extract(stegoPath, out var o), o);
    }

    /// <summary>Adds forward-error-correction redundancy to <paramref name="data"/>.</summary>
    /// <param name="data">The bytes to protect against bit flips.</param>
    /// <param name="scheme">The code to apply.</param>
    /// <returns>The encoded bytes, larger than the input.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for an unknown scheme.</exception>
    public static unsafe byte[] FecEncode(ReadOnlySpan<byte> data, FecScheme scheme)
    {
        fixed (byte* d = data)
            return Interop.Take(NativeMethods.cipherbird_fec_encode(d, (nuint)data.Length, (int)scheme, out var o), o);
    }

    /// <summary>Removes the redundancy <see cref="FecEncode"/> added, correcting what errors it can.</summary>
    /// <param name="data">The encoded bytes.</param>
    /// <param name="scheme">The code they were encoded with.</param>
    /// <param name="originalLength">The length of the data before encoding.</param>
    /// <returns>The recovered bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="originalLength"/> is negative.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for an unknown scheme; an error status for input that does not decode.</exception>
    public static unsafe byte[] FecDecode(ReadOnlySpan<byte> data, FecScheme scheme, int originalLength)
    {
        nuint n = Interop.Length(originalLength, nameof(originalLength));
        fixed (byte* d = data)
            return Interop.Take(NativeMethods.cipherbird_fec_decode(d, (nuint)data.Length, (int)scheme, n, out var o), o);
    }
}
