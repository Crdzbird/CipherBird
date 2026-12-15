namespace CipherBirdNet;

/// <summary>A built-in layer: one engine AEAD under its reserved id.</summary>
internal sealed class BuiltinLayer : ProtectionLayer, IBuiltin
{
    private readonly Func<byte[], byte[], byte[], byte[]> _seal;
    private readonly Func<byte[], byte[], byte[], byte[]> _open;

    internal BuiltinLayer(int id, string wireName,
                          Func<byte[], byte[], byte[], byte[]> seal, Func<byte[], byte[], byte[], byte[]> open)
    {
        Id = id;
        WireName = wireName;
        _seal = seal;
        _open = open;
    }

    public override int Id { get; }

    public override string WireName { get; }

    public override byte[] Seal(byte[] key, byte[] aad, byte[] plaintext) => _seal(key, aad, plaintext);

    public override byte[] Open(byte[] key, byte[] aad, byte[] ciphertext) => _open(key, aad, ciphertext);
}
