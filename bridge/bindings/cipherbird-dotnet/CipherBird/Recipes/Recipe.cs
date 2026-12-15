using System.Text;

namespace CipherBirdNet;

/// <summary>
/// A composable protection pipeline: say once how data is to be protected,
/// then <see cref="Seal"/> and <see cref="Open"/> with the same recipe.
/// </summary>
/// <remarks>
/// <para>Create one with <see cref="CipherBird.NewRecipe"/>, choose a key
/// (<see cref="WithKey"/>, <see cref="WithPassphrase"/>,
/// <see cref="WithKeyFile"/> or <see cref="WithKeySource"/>), and optionally
/// layers, a signature and forward error correction.</para>
/// <para>The envelope records its own layers, key source, salt and costs, so
/// opening needs only the key. Every layer is keyed by HKDF under its own
/// info string, the header is authenticated by every layer, the order is
/// fixed (sign, encrypt, then correct), and everything fails closed.</para>
/// <para>The envelope format is the same in every CipherBird binding: one
/// sealed here opens in Dart, Go, Node, Swift, Java, Python, Ruby or Rust.
/// A recipe is not thread-safe while it is being configured; once
/// configured, Seal and Open may run on many threads.</para>
/// </remarks>
public sealed partial class Recipe
{
    private readonly SecurityProfile _profile;
    private List<ProtectionLayer> _layers;
    private KeySource? _source;
    private SignatureScheme? _signer;
    private SignatureScheme? _verifier;
    private byte[]? _verifierKey;
    private FecScheme _fec = FecScheme.None;
    private ulong _argonOps;
    private ulong _argonMemory;

    internal Recipe(SecurityProfile profile)
    {
        _profile = profile;
        _layers = new List<ProtectionLayer>(profile.Cascade());
        _argonOps = profile.Argon2Ops();
        _argonMemory = profile.Argon2Memory();
    }

    /// <summary>Uses any <see cref="KeySource"/>, built in or your own.</summary>
    /// <param name="source">The key source; a custom one needs an id from 128 to 255.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException">A custom source with a reserved id.</exception>
    public Recipe WithKeySource(KeySource source)
    {
        PartIds.RequireValid(source, source.Id, "key source");
        _source = source;
        return this;
    }

    /// <summary>Derives the root key from a passphrase with Argon2id at the profile's cost.</summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <returns>This recipe.</returns>
    public Recipe WithPassphrase(string passphrase) => WithKeySource(new PassphraseKeySource(passphrase));

    /// <summary>Uses a 32-byte full-entropy key directly; nothing is stretched.</summary>
    /// <param name="key">Exactly 32 bytes, such as <c>CipherBird.RandomBytes(32)</c> or a KEM shared secret.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not 32 bytes.</exception>
    public Recipe WithKey(ReadOnlySpan<byte> key) => WithKeySource(new RawKeySource(key));

    /// <summary>Derives the root key from a media file; the same file gives the same key on any machine.</summary>
    /// <param name="path">The key file.</param>
    /// <returns>This recipe.</returns>
    public Recipe WithKeyFile(string path) => WithKeySource(new KeyFileSource(path));

    /// <summary>Replaces the profile's cascade with exactly these layers.</summary>
    /// <param name="layers">The layers, innermost first; at least one.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException">The list is empty, or a custom layer has a reserved id.</exception>
    public Recipe WithLayers(IEnumerable<ProtectionLayer> layers)
    {
        ArgumentNullException.ThrowIfNull(layers);
        var list = new List<ProtectionLayer>(layers);
        if (list.Count == 0) throw new ArgumentException("cipherbird: a recipe needs at least one layer", nameof(layers));
        foreach (var layer in list) PartIds.RequireValid(layer, layer.Id, "layer");
        _layers = list;
        return this;
    }

    /// <summary>Adds one more layer outside the current cascade.</summary>
    /// <param name="layer">The layer.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException">A custom layer with a reserved id.</exception>
    public Recipe AddLayer(ProtectionLayer layer)
    {
        PartIds.RequireValid(layer, layer.Id, "layer");
        _layers.Add(layer);
        return this;
    }

    /// <summary>Overrides the profile's Argon2id cost; it matters only with <see cref="WithPassphrase"/>. The envelope records it.</summary>
    /// <param name="ops">Passes over memory, at least 1.</param>
    /// <param name="memoryBytes">Memory in bytes, a multiple of 1024.</param>
    /// <returns>This recipe.</returns>
    public Recipe Argon2Cost(ulong ops, ulong memoryBytes)
    {
        _argonOps = ops;
        _argonMemory = memoryBytes;
        return this;
    }

    /// <summary>Signs the plaintext with any <see cref="SignatureScheme"/>, built in or your own.</summary>
    /// <param name="scheme">The scheme, holding a secret key.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException">A custom scheme with a reserved id.</exception>
    public Recipe SignedWith(SignatureScheme scheme)
    {
        PartIds.RequireValid(scheme, scheme.Id, "signature scheme");
        _signer = scheme;
        return this;
    }

    /// <summary>Verifies with any <see cref="SignatureScheme"/>; required to open an envelope signed by a custom scheme.</summary>
    /// <param name="scheme">The scheme, holding the public key.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException">A custom scheme with a reserved id.</exception>
    public Recipe VerifiedWith(SignatureScheme scheme)
    {
        PartIds.RequireValid(scheme, scheme.Id, "signature scheme");
        _verifier = scheme;
        _verifierKey = null;
        return this;
    }

    /// <summary>
    /// Signs the plaintext before it is encrypted with a built-in scheme, so
    /// the signature stays confidential and proves who sealed it.
    /// </summary>
    /// <param name="secretKey">The signer's secret key.</param>
    /// <param name="algorithm">Ed25519 (the default) or Hybrid.</param>
    /// <returns>This recipe.</returns>
    /// <exception cref="ArgumentException"><paramref name="algorithm"/> is None.</exception>
    public Recipe SignedBy(byte[] secretKey, SignatureAlgorithm algorithm = SignatureAlgorithm.Ed25519) => algorithm switch
    {
        SignatureAlgorithm.Ed25519 => SignedWith(new Ed25519Signature(secretKey: secretKey)),
        SignatureAlgorithm.Hybrid => SignedWith(new HybridSignature(secretKey: secretKey)),
        _ => throw new ArgumentException("cipherbird: SignedBy needs a real algorithm", nameof(algorithm)),
    };

    /// <summary>
    /// The public key <see cref="Open"/> checks the signature against, for
    /// either built-in scheme (the envelope records which). A signed envelope
    /// does not open without a verifier.
    /// </summary>
    /// <param name="publicKey">The signer's public key.</param>
    /// <returns>This recipe.</returns>
    public Recipe VerifiedBy(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        _verifier = null;
        _verifierKey = (byte[])publicKey.Clone();
        return this;
    }

    /// <summary>Adds forward error correction around the finished envelope, so it survives some bit flips.</summary>
    /// <param name="scheme">The code to apply.</param>
    /// <returns>This recipe.</returns>
    public Recipe WithFec(FecScheme scheme)
    {
        _fec = scheme;
        return this;
    }

    /// <summary>A readable summary of the recipe, for logs and code review.</summary>
    /// <returns>Several lines naming the profile, key source, layers, signature and FEC.</returns>
    public string Describe()
    {
        var names = string.Join(" -> ", _layers.ConvertAll(l => l.WireName));
        var text = new StringBuilder()
            .Append($"Recipe({_profile.ToString().ToLowerInvariant()})\n")
            .Append($"  key      : {_source?.Label ?? "(unset)"}\n")
            .Append($"  layers   : {names}\n")
            .Append($"  signature: {_signer?.Label ?? "none"}\n")
            .Append($"  fec      : {(int)_fec}\n");
        if (_source is PassphraseKeySource)
            text.Append($"  argon2id : ops={_argonOps}, mem={_argonMemory / (1024 * 1024)}MiB\n");
        return text.ToString();
    }

    /// <summary>Seals the envelope and hides it inside a copy of a media file, as defence in depth.</summary>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <param name="coverPath">The carrier file.</param>
    /// <param name="outputPath">Where to write the carrier with the envelope.</param>
    /// <exception cref="CipherBirdException">Sealing or embedding failed; see <see cref="CipherBird.StegoEmbed"/>.</exception>
    public void SealIntoCarrier(ReadOnlySpan<byte> plaintext, string coverPath, string outputPath)
        => CipherBird.StegoEmbed(coverPath, Seal(plaintext), outputPath);

    /// <summary>Extracts and opens an envelope written by <see cref="SealIntoCarrier"/>.</summary>
    /// <param name="stegoPath">The carrier file.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CipherBirdException">Extraction or opening failed.</exception>
    public byte[] OpenFromCarrier(string stegoPath) => Open(CipherBird.StegoExtract(stegoPath));
}
