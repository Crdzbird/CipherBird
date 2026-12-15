namespace CipherBirdNet;

/// <summary>One authenticated-encryption layer of a <see cref="Recipe"/> cascade.</summary>
/// <remarks>
/// <para>Subclass it to add your own layer, then <see cref="Register"/> it on
/// both the sealing and the opening side (the envelope stores only the id).
/// <see cref="Seal"/> must be authenticated encryption that binds the AAD,
/// and <see cref="Open"/> must throw on any modification. The key is fresh
/// for every layer of every envelope and is wiped after the call; never keep
/// it. To compose several ciphers into one layer, use <see cref="CascadeLayer"/>.</para>
/// <code>
/// sealed class MyLayer : ProtectionLayer
/// {
///     public override int Id => 200;
///     public override string WireName => "my-xchacha";
///     public override byte[] Seal(byte[] key, byte[] aad, byte[] plaintext) => CipherBird.XChaCha20Encrypt(plaintext, key, aad);
///     public override byte[] Open(byte[] key, byte[] aad, byte[] ciphertext) => CipherBird.XChaCha20Decrypt(ciphertext, key, aad);
/// }
/// ProtectionLayer.Register(new MyLayer());
/// </code>
/// </remarks>
public abstract class ProtectionLayer
{
    /// <summary>XChaCha20-Poly1305 (id 1): large nonce, no timing-sensitive tables.</summary>
    public static readonly ProtectionLayer XChaCha20Poly1305 = new BuiltinLayer(1, "xchacha20Poly1305",
        (k, a, p) => CipherBird.XChaCha20Encrypt(p, k, a), (k, a, c) => CipherBird.XChaCha20Decrypt(c, k, a));

    /// <summary>AES-256-GCM (id 2): a cipher family independent of ChaCha.</summary>
    public static readonly ProtectionLayer Aes256Gcm = new BuiltinLayer(2, "aes256Gcm",
        (k, a, p) => CipherBird.Aes256GcmEncrypt(p, k, a), (k, a, c) => CipherBird.Aes256GcmDecrypt(c, k, a));

    /// <summary>Key-committing AEAD (id 3): the envelope opens under exactly one key.</summary>
    public static readonly ProtectionLayer Committing = new BuiltinLayer(3, "committing",
        (k, a, p) => CipherBird.CommittingEncrypt(p, k, a), (k, a, c) => CipherBird.CommittingDecrypt(c, k, a));

    /// <summary>A whole MolecularVault (cascade plus committing layer) as one layer (id 4).</summary>
    public static readonly ProtectionLayer Molecular = new BuiltinLayer(4, "molecular",
        (k, a, p) => CipherBird.MolecularSealWithKey(p, k, a), (k, a, c) => CipherBird.MolecularOpenWithKey(c, k, a));

    private static readonly Dictionary<int, ProtectionLayer> Registry = new()
    {
        [1] = XChaCha20Poly1305,
        [2] = Aes256Gcm,
        [3] = Committing,
        [4] = Molecular,
    };

    /// <summary>The id recorded in the envelope header: 1 to 4 built in, 128 to 255 custom.</summary>
    public abstract int Id { get; }

    /// <summary>The name that feeds this layer's key derivation; part of the wire format, so never change it.</summary>
    public abstract string WireName { get; }

    /// <summary>Encrypts and authenticates <paramref name="plaintext"/>, binding <paramref name="aad"/>.</summary>
    /// <param name="key">A fresh 32-byte key for this layer of this envelope.</param>
    /// <param name="aad">The envelope header, which must be authenticated.</param>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <returns>The ciphertext.</returns>
    public abstract byte[] Seal(byte[] key, byte[] aad, byte[] plaintext);

    /// <summary>The inverse of <see cref="Seal"/>; must throw on any modification.</summary>
    /// <param name="key">The same key <see cref="Seal"/> received.</param>
    /// <param name="aad">The same header.</param>
    /// <param name="ciphertext">The output of <see cref="Seal"/>.</param>
    /// <returns>The plaintext.</returns>
    public abstract byte[] Open(byte[] key, byte[] aad, byte[] ciphertext);

    /// <summary>
    /// Makes a custom layer resolvable by id when an envelope is opened.
    /// Registering the same id again under another <see cref="WireName"/> is refused.
    /// </summary>
    /// <param name="layer">The layer, with an id from 128 to 255.</param>
    /// <exception cref="ArgumentException">The id is outside 128 to 255.</exception>
    /// <exception cref="InvalidOperationException">The id is already registered under another name.</exception>
    public static void Register(ProtectionLayer layer)
    {
        PartIds.RequireValid(layer, layer.Id, "layer");
        lock (Registry)
        {
            if (Registry.TryGetValue(layer.Id, out var existing) && existing.WireName != layer.WireName)
                throw new InvalidOperationException(
                    $"cipherbird: layer id {layer.Id} is already registered as '{existing.WireName}'");
            Registry[layer.Id] = layer;
        }
    }

    /// <summary>The layer's <see cref="WireName"/>.</summary>
    /// <returns>The wire name.</returns>
    public override string ToString() => WireName;

    internal static ProtectionLayer FromId(int id)
    {
        lock (Registry)
        {
            return Registry.TryGetValue(id, out var layer) ? layer : throw new CipherBirdException(
                $"cipherbird: unknown protection layer id {id}; ProtectionLayer.Register it before opening");
        }
    }
}
