namespace CipherBirdNet;

/// <summary>
/// Carried by the built-in recipe parts only, so a subclass from another
/// assembly can never claim a reserved id by pretending to be built in.
/// </summary>
internal interface IBuiltin
{
}

/// <summary>The id ranges of recipe parts: 0 to 127 built in, 128 to 255 custom.</summary>
internal static class PartIds
{
    internal const int CustomMin = 128;
    internal const int CustomMax = 255;

    internal static void RequireValid(object part, int id, string what)
    {
        ArgumentNullException.ThrowIfNull(part);
        if (part is IBuiltin) return;
        if (id < CustomMin || id > CustomMax)
            throw new ArgumentException(
                $"cipherbird: custom {what} ids must be in {CustomMin}..{CustomMax} (0-127 are reserved), got {id}");
    }
}
