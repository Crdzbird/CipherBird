namespace CipherBirdNet;

/// <summary>
/// Forward-error-correction schemes for <see cref="CipherBird.FecEncode"/>
/// and <see cref="Recipe.WithFec"/>. They repair bit flips in a stored or
/// transmitted envelope; they are not encryption.
/// </summary>
public enum FecScheme
{
    /// <summary>No redundancy. Full capacity, no error tolerance.</summary>
    None = 0,
    /// <summary>Each bit repeated 3 times; corrects 1 error per triple.</summary>
    Repetition3 = 1,
    /// <summary>Each bit repeated 5 times; corrects 2 errors per group.</summary>
    Repetition5 = 2,
    /// <summary>Hamming(7,4): corrects 1 error per 7-bit block.</summary>
    Hamming74 = 3,
}
