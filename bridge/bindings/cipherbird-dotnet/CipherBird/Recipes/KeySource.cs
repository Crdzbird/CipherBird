namespace CipherBirdNet;

/// <summary>Where a <see cref="Recipe"/>'s 32-byte root key comes from.</summary>
/// <remarks>
/// Subclass it for a hardware token, a KMS or a keyring unlock: anything that
/// produces the same 32 bytes again when the envelope is opened. The recipe
/// refuses any other length. Custom sources use ids 128 to 255.
/// </remarks>
public abstract class KeySource
{
    /// <summary>The id recorded in the envelope header: 0 to 2 built in, 128 to 255 custom.</summary>
    public abstract int Id { get; }

    /// <summary>A readable name, shown by <see cref="Recipe.Describe"/>.</summary>
    public abstract string Label { get; }

    /// <summary>Produces the root key.</summary>
    /// <param name="salt">16 random bytes, fresh for every envelope and stored in it.</param>
    /// <param name="argon2Ops">The recipe's Argon2id pass count, for sources that stretch a weak secret.</param>
    /// <param name="argon2Memory">The recipe's Argon2id memory cost in bytes.</param>
    /// <returns>Exactly 32 bytes.</returns>
    public abstract byte[] DeriveRoot(byte[] salt, ulong argon2Ops, ulong argon2Memory);
}
