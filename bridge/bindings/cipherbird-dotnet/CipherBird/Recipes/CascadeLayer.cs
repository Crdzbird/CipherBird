using System.Security.Cryptography;
using System.Text;

namespace CipherBirdNet;

/// <summary>
/// A layer made of other layers: the way to compose several ciphers into
/// one custom layer. Subclass it, or create it directly, then
/// <see cref="ProtectionLayer.Register"/> it.
/// </summary>
/// <remarks>
/// <code>
/// sealed class BeltAndBraces : CascadeLayer
/// {
///     public BeltAndBraces() : base(201, "belt-and-braces",
///         new[] { ProtectionLayer.XChaCha20Poly1305, ProtectionLayer.Aes256Gcm }) { }
/// }
/// </code>
/// Each inner layer gets its own subkey, derived with HKDF from this layer's
/// key under the inner index and <see cref="ProtectionLayer.WireName"/>, so
/// two ciphers never share a key. Every inner layer binds the AAD. Cascades nest.
/// </remarks>
public class CascadeLayer : ProtectionLayer
{
    private readonly int _id;
    private readonly string _wireName;

    /// <summary>Creates a cascade.</summary>
    /// <param name="id">The id recorded in the envelope, 128 to 255.</param>
    /// <param name="wireName">The name that feeds the key derivation.</param>
    /// <param name="layers">The inner layers, innermost first; at least one.</param>
    /// <exception cref="ArgumentException"><paramref name="layers"/> is empty.</exception>
    public CascadeLayer(int id, string wireName, IEnumerable<ProtectionLayer> layers)
    {
        ArgumentNullException.ThrowIfNull(wireName);
        ArgumentNullException.ThrowIfNull(layers);
        var list = new List<ProtectionLayer>(layers);
        if (list.Count == 0) throw new ArgumentException($"cipherbird: CascadeLayer '{wireName}' has no layers", nameof(layers));
        _id = id;
        _wireName = wireName;
        Layers = list;
    }

    /// <summary>The inner layers, innermost first.</summary>
    public IReadOnlyList<ProtectionLayer> Layers { get; }

    /// <inheritdoc/>
    public sealed override int Id => _id;

    /// <inheritdoc/>
    public sealed override string WireName => _wireName;

    /// <inheritdoc/>
    public override byte[] Seal(byte[] key, byte[] aad, byte[] plaintext)
    {
        var body = plaintext;
        for (var i = 0; i < Layers.Count; i++) body = Apply(i, key, aad, body, seal: true);
        return body;
    }

    /// <inheritdoc/>
    public override byte[] Open(byte[] key, byte[] aad, byte[] ciphertext)
    {
        var body = ciphertext;
        for (var i = Layers.Count - 1; i >= 0; i--) body = Apply(i, key, aad, body, seal: false);
        return body;
    }

    private byte[] Apply(int index, byte[] key, byte[] aad, byte[] data, bool seal)
    {
        var info = Encoding.UTF8.GetBytes($"{_wireName}/{index}/{Layers[index].WireName}");
        var subKey = CipherBird.HkdfDerive(key, default, info, 32);
        try { return seal ? Layers[index].Seal(subKey, aad, data) : Layers[index].Open(subKey, aad, data); }
        finally { CryptographicOperations.ZeroMemory(subKey); }
    }
}
