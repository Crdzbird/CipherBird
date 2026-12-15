using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace CipherBirdNet;

public sealed partial class Recipe
{
    private const byte EnvelopeVersion = 1;
    private const int SaltLength = 16;
    private static readonly byte[] Magic = "CLRC"u8.ToArray();
    private static readonly byte[] FecMagic = "CLFC"u8.ToArray();

    /// <summary>Protects <paramref name="plaintext"/>.</summary>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <returns>The envelope: a header naming the parts, then the layered ciphertext.</returns>
    /// <exception cref="CipherBirdException">No key was set, or a part failed.</exception>
    public byte[] Seal(ReadOnlySpan<byte> plaintext)
    {
        var source = RequireSource();
        var salt = CipherBird.RandomBytes(SaltLength);
        var header = BuildHeader(source, salt);
        var root = RootKey(source, salt, _argonOps, _argonMemory);
        var message = plaintext.ToArray();
        var body = _signer is null ? message : PrefixLengthed(_signer.Sign(message), message);
        for (var i = 0; i < _layers.Count; i++) body = ApplyLayer(_layers[i], i, root, salt, header, body, seal: true);
        var envelope = new byte[header.Length + body.Length];
        header.CopyTo(envelope, 0);
        body.CopyTo(envelope, header.Length);
        return _fec == FecScheme.None ? envelope : WrapFec(envelope);
    }

    /// <summary>Recovers the plaintext from an envelope sealed with the same key.</summary>
    /// <param name="envelope">The output of <see cref="Seal"/>, from any CipherBird binding.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CipherBirdException">
    /// <see cref="CipherBirdStatus.Verify"/> for a wrong key, a modified byte or
    /// a signature that does not hold; <see cref="CipherBirdStatus.Format"/>
    /// for bytes that are not an envelope; <see cref="CipherBirdStatus.Argument"/>
    /// when the envelope was sealed with another kind of key source;
    /// <see cref="CipherBirdStatus.Failed"/> when it is signed and no verifier was set.
    /// </exception>
    public byte[] Open(ReadOnlySpan<byte> envelope)
    {
        var source = RequireSource();
        var inner = UnwrapFec(envelope.ToArray());
        var (header, layers, salt, signatureId, ops, memory) = ParseHeader(inner, source);
        var root = RootKey(source, salt, ops, memory);
        var body = inner[header.Length..];
        for (var i = layers.Count - 1; i >= 0; i--) body = ApplyLayer(layers[i], i, root, salt, header, body, seal: false);
        return signatureId == 0 ? body : Verified(body, signatureId);
    }

    private byte[] Verified(byte[] body, int signatureId)
    {
        if (body.Length < 4) throw new CipherBirdException(CipherBirdStatus.Format, "cipherbird: malformed signed payload");
        var n = BinaryPrimitives.ReadUInt32BigEndian(body.AsSpan(0, 4));
        if (n > (uint)(body.Length - 4)) throw new CipherBirdException(CipherBirdStatus.Format, "cipherbird: malformed signed payload");
        var signature = body[4..(4 + (int)n)];
        var plaintext = body[(4 + (int)n)..];
        var verifier = _verifier ?? BuiltinVerifier(signatureId);
        if (verifier is null && _verifierKey is not null)
            throw new CipherBirdException($"cipherbird: envelope was signed with scheme id {signatureId}, which is not a built-in; "
                                          + "supply that SignatureScheme with VerifiedWith");
        if (verifier is null)
            throw new CipherBirdException("cipherbird: envelope is signed but no verifier was supplied; "
                                          + "call VerifiedBy/VerifiedWith so the signature is actually checked");
        if (verifier.Id != signatureId)
            throw new CipherBirdException($"cipherbird: envelope was signed with scheme id {signatureId}, "
                                          + $"but the verifier is '{verifier.Label}' (id {verifier.Id})");
        if (!verifier.Verify(plaintext, signature))
            throw new CipherBirdException(CipherBirdStatus.Verify, "cipherbird: signature verification failed");
        return plaintext;
    }

    private KeySource RequireSource()
        => _source ?? throw new CipherBirdException("cipherbird: no key set; call WithKey/WithPassphrase/WithKeyFile/WithKeySource");

    private SignatureScheme? BuiltinVerifier(int id) => _verifierKey is null ? null : id switch
    {
        1 => new Ed25519Signature(publicKey: _verifierKey),
        2 => new HybridSignature(publicKey: _verifierKey),
        _ => null,
    };

    private static byte[] RootKey(KeySource source, byte[] salt, ulong ops, ulong memory)
    {
        var root = source.DeriveRoot(salt, ops, memory);
        if (root is null || root.Length != 32)
            throw new CipherBirdException(
                $"cipherbird: key source '{source.Label}' produced {root?.Length ?? 0} bytes; the root key must be exactly 32");
        return root;
    }

    private static byte[] ApplyLayer(ProtectionLayer layer, int index, byte[] root, byte[] salt,
                                     byte[] header, byte[] data, bool seal)
    {
        var info = Encoding.UTF8.GetBytes($"cryptolib/recipe/v1/layer{index}/{layer.WireName}");
        var key = CipherBird.HkdfDerive(root, salt, info, 32);
        try { return seal ? layer.Seal(key, header, data) : layer.Open(key, header, data); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private byte[] BuildHeader(KeySource source, byte[] salt)
    {
        var header = new List<byte>(8 + _layers.Count + SaltLength + 8);
        header.AddRange(Magic);
        header.Add(EnvelopeVersion);
        header.Add((byte)source.Id);
        header.Add((byte)(_signer?.Id ?? 0));
        header.Add((byte)_layers.Count);
        foreach (var layer in _layers) header.Add((byte)layer.Id);
        header.AddRange(salt);
        var costs = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(costs.AsSpan(0, 4), (uint)_argonOps);
        BinaryPrimitives.WriteUInt32BigEndian(costs.AsSpan(4, 4), (uint)_argonMemory);
        header.AddRange(costs);
        return header.ToArray();
    }

    private static (byte[] Header, List<ProtectionLayer> Layers, byte[] Salt, int SignatureId, ulong Ops, ulong Memory)
        ParseHeader(byte[] envelope, KeySource source)
    {
        if (envelope.Length < 8 + SaltLength + 8) throw new CipherBirdException(CipherBirdStatus.Format, "cipherbird: envelope too short");
        if (!envelope.AsSpan(0, 4).SequenceEqual(Magic))
            throw new CipherBirdException(CipherBirdStatus.Format, "cipherbird: not a CryptoRecipe envelope");
        if (envelope[4] != EnvelopeVersion)
            throw new CipherBirdException(CipherBirdStatus.Format, $"cipherbird: unsupported envelope version {envelope[4]}");
        if (envelope[5] != source.Id)
            throw new CipherBirdException(CipherBirdStatus.Argument,
                $"cipherbird: envelope was sealed with key source id {envelope[5]}, "
                + $"but this recipe is configured for '{source.Label}' (id {source.Id})");
        int count = envelope[7];
        var headerLength = 8 + count + SaltLength + 8;
        if (envelope.Length < headerLength) throw new CipherBirdException(CipherBirdStatus.Format, "cipherbird: truncated envelope header");
        var layers = new List<ProtectionLayer>(count);
        for (var i = 0; i < count; i++) layers.Add(ProtectionLayer.FromId(envelope[8 + i]));
        var salt = envelope[(8 + count)..(8 + count + SaltLength)];
        var costs = envelope.AsSpan(8 + count + SaltLength, 8);
        return (envelope[..headerLength], layers, salt, envelope[6],
                BinaryPrimitives.ReadUInt32BigEndian(costs[..4]), BinaryPrimitives.ReadUInt32BigEndian(costs[4..]));
    }

    private byte[] WrapFec(byte[] envelope)
    {
        var encoded = CipherBird.FecEncode(envelope, _fec);
        var wrapped = new byte[9 + encoded.Length];
        FecMagic.CopyTo(wrapped, 0);
        wrapped[4] = (byte)_fec;
        BinaryPrimitives.WriteUInt32BigEndian(wrapped.AsSpan(5, 4), (uint)envelope.Length);
        encoded.CopyTo(wrapped, 9);
        return wrapped;
    }

    private static byte[] UnwrapFec(byte[] data)
    {
        if (data.Length < 9 || !data.AsSpan(0, 4).SequenceEqual(FecMagic)) return data;
        var originalLength = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(5, 4));
        if (originalLength > int.MaxValue) throw new CipherBirdException(CipherBirdStatus.Format, "cipherbird: malformed FEC frame");
        return CipherBird.FecDecode(data.AsSpan(9), (FecScheme)data[4], (int)originalLength);
    }

    private static byte[] PrefixLengthed(byte[] prefix, byte[] rest)
    {
        var joined = new byte[4 + prefix.Length + rest.Length];
        BinaryPrimitives.WriteUInt32BigEndian(joined.AsSpan(0, 4), (uint)prefix.Length);
        prefix.CopyTo(joined, 4);
        rest.CopyTo(joined, 4 + prefix.Length);
        return joined;
    }
}
