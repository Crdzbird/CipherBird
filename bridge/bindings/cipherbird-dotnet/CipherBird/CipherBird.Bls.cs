using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>A fresh BLS12-381 key pair (minimal-public-key-size variant, basic scheme).</summary>
    /// <returns>Secret key 32 bytes; public key 48 bytes (compressed G1).</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Unavailable"/> when the engine lacks the BLS family.</exception>
    public static KeyPair BlsKeygen() => Interop.TakePair(NativeMethods.cipherbird_bls_keygen(out var kp), kp);

    /// <summary>The BLS key pair of some input key material; the same material always gives the same pair.</summary>
    /// <param name="keyMaterial">At least 32 bytes of secret, uniformly random material.</param>
    /// <returns>The key pair.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for material shorter than 32 bytes.</exception>
    public static unsafe KeyPair BlsKeygenFromIkm(ReadOnlySpan<byte> keyMaterial)
    {
        fixed (byte* ikm = keyMaterial)
            return Interop.TakePair(NativeMethods.cipherbird_bls_keygen_from_ikm(ikm, (nuint)keyMaterial.Length, out var kp), kp);
    }

    /// <summary>Signs <paramref name="message"/> with BLS.</summary>
    /// <param name="message">The bytes to sign.</param>
    /// <param name="secretKey">The 32-byte secret key.</param>
    /// <returns>The 96-byte signature (compressed G2).</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key of the wrong size.</exception>
    public static unsafe byte[] BlsSign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretKey)
    {
        fixed (byte* m = message)
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_bls_sign(m, (nuint)message.Length, sk, (nuint)secretKey.Length, out var o), o);
    }

    /// <summary>Verifies a BLS signature.</summary>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The 96-byte signature.</param>
    /// <param name="publicKey">The signer's 48-byte public key.</param>
    /// <returns>True when the signature holds; false otherwise or for malformed input.</returns>
    public static unsafe bool BlsVerify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        fixed (byte* m = message)
        fixed (byte* sig = signature)
        fixed (byte* pk = publicKey)
            return Interop.Holds(NativeMethods.cipherbird_bls_verify(
                m, (nuint)message.Length, sig, (nuint)signature.Length, pk, (nuint)publicKey.Length));
    }

    /// <summary>Combines several BLS signatures into one of the same size.</summary>
    /// <param name="signatures">The 96-byte signatures, at least one.</param>
    /// <returns>The 96-byte aggregate signature.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="signatures"/> is null.</exception>
    /// <exception cref="ArgumentException">An element is null.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for an empty list or a malformed signature.</exception>
    public static unsafe byte[] BlsAggregate(IReadOnlyList<byte[]> signatures)
    {
        using var sigs = new PinnedArrays(signatures, nameof(signatures));
        fixed (IntPtr* p = sigs.Pointers)
        fixed (nuint* lens = sigs.Lengths)
            return Interop.Take(NativeMethods.cipherbird_bls_aggregate((byte**)p, lens, (nuint)sigs.Count, out var o), o);
    }

    /// <summary>
    /// Verifies an aggregate signature over distinct messages, where
    /// <paramref name="messages"/>[i] was signed by the owner of
    /// <paramref name="publicKeys"/>[i]. The messages must all differ (basic scheme).
    /// </summary>
    /// <param name="messages">The signed messages.</param>
    /// <param name="publicKeys">One public key per message, in the same order.</param>
    /// <param name="aggregateSignature">The output of <see cref="BlsAggregate"/>.</param>
    /// <returns>True when every signature in the aggregate holds; false otherwise or for malformed input.</returns>
    /// <exception cref="ArgumentNullException">A list is null.</exception>
    /// <exception cref="ArgumentException">The lists differ in length, or an element is null.</exception>
    public static unsafe bool BlsAggregateVerify(IReadOnlyList<byte[]> messages, IReadOnlyList<byte[]> publicKeys,
                                                 ReadOnlySpan<byte> aggregateSignature)
    {
        using var msgs = new PinnedArrays(messages, nameof(messages));
        using var pks = new PinnedArrays(publicKeys, nameof(publicKeys));
        if (msgs.Count != pks.Count)
            throw new ArgumentException("cipherbird: messages and publicKeys must have the same length", nameof(publicKeys));
        fixed (IntPtr* m = msgs.Pointers)
        fixed (nuint* mLens = msgs.Lengths)
        fixed (IntPtr* k = pks.Pointers)
        fixed (nuint* kLens = pks.Lengths)
        fixed (byte* agg = aggregateSignature)
            return Interop.Holds(NativeMethods.cipherbird_bls_aggregate_verify(
                (byte**)m, mLens, (byte**)k, kLens, (nuint)msgs.Count, agg, (nuint)aggregateSignature.Length));
    }
}
