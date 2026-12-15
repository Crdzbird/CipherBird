namespace CipherBirdNet.Tests;

internal sealed class MyLayer : ProtectionLayer
{
    public override int Id => 200;
    public override string WireName => "my-xchacha";
    public override byte[] Seal(byte[] key, byte[] aad, byte[] plaintext) => CipherBird.XChaCha20Encrypt(plaintext, key, aad);
    public override byte[] Open(byte[] key, byte[] aad, byte[] ciphertext) => CipherBird.XChaCha20Decrypt(ciphertext, key, aad);
}

internal sealed class BeltAndBraces : CascadeLayer
{
    public BeltAndBraces() : base(201, "belt-and-braces",
        new ProtectionLayer[] { ProtectionLayer.XChaCha20Poly1305, ProtectionLayer.Aes256Gcm, new MyLayer() })
    {
    }
}

internal sealed class Impostor : ProtectionLayer
{
    public override int Id => 3;
    public override string WireName => "committing";
    public override byte[] Seal(byte[] key, byte[] aad, byte[] plaintext) => plaintext;
    public override byte[] Open(byte[] key, byte[] aad, byte[] ciphertext) => ciphertext;
}

internal sealed class TokenSource : KeySource
{
    private readonly byte[] _token;
    public TokenSource(byte[] token) => _token = token;
    public override int Id => 210;
    public override string Label => "token";
    public override byte[] DeriveRoot(byte[] salt, ulong argon2Ops, ulong argon2Memory) => (byte[])_token.Clone();
}

internal sealed class WeakSource : KeySource
{
    public override int Id => 211;
    public override string Label => "weak";
    public override byte[] DeriveRoot(byte[] salt, ulong argon2Ops, ulong argon2Memory) => new byte[16];
}

internal sealed class PrefixedEd25519 : SignatureScheme
{
    private readonly byte[]? _secretKey;
    private readonly byte[]? _publicKey;
    public PrefixedEd25519(byte[]? secretKey = null, byte[]? publicKey = null)
    {
        _secretKey = secretKey;
        _publicKey = publicKey;
    }
    public override int Id => 220;
    public override string Label => "prefixed-ed25519";
    public override byte[] Sign(byte[] message) => CipherBird.Ed25519Sign(Tag(message), _secretKey!);
    public override bool Verify(byte[] message, byte[] signature) => CipherBird.Ed25519Verify(Tag(message), signature, _publicKey!);
    private static byte[] Tag(byte[] message) => "custom:"u8.ToArray().Concat(message).ToArray();
}

internal sealed class FakeEd25519 : SignatureScheme
{
    public override int Id => 1;
    public override string Label => "fake";
    public override byte[] Sign(byte[] message) => new byte[64];
    public override bool Verify(byte[] message, byte[] signature) => true;
}
