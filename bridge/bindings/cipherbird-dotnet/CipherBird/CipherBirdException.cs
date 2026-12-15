namespace CipherBirdNet;

/// <summary>
/// A failure reported by the engine or by <see cref="Recipe"/> validation.
/// Branch on <see cref="Status"/> (for example
/// <see cref="CipherBirdStatus.Verify"/> for a tampered ciphertext against
/// <see cref="CipherBirdStatus.Argument"/> for a key of the wrong size), not
/// on the message, which is for people and may change.
/// </summary>
public sealed class CipherBirdException : Exception
{
    /// <summary>A failure of kind <see cref="CipherBirdStatus.Failed"/>.</summary>
    /// <param name="message">What went wrong.</param>
    public CipherBirdException(string message) : this(CipherBirdStatus.Failed, message) { }

    /// <summary>A failure with the given status.</summary>
    /// <param name="status">The kind of failure.</param>
    /// <param name="message">What went wrong; when empty, the status name is used.</param>
    public CipherBirdException(CipherBirdStatus status, string message)
        : base(Describe(status, message)) => Status = status;

    /// <summary>The kind of failure: the engine's CIPHERBIRD_E_* status.</summary>
    public CipherBirdStatus Status { get; }

    /// <summary>The status as the C constant's name, such as "CIPHERBIRD_E_VERIFY".</summary>
    public string StatusName => NameOf(Status);

    /// <summary>The C constant's name for a status.</summary>
    /// <param name="status">Any status, known or not.</param>
    /// <returns>Such as "CIPHERBIRD_E_VERIFY"; "CIPHERBIRD_E_UNKNOWN" for a code this binding does not know.</returns>
    public static string NameOf(CipherBirdStatus status) => status switch
    {
        CipherBirdStatus.Ok => "CIPHERBIRD_OK",
        CipherBirdStatus.Argument => "CIPHERBIRD_E_ARGUMENT",
        CipherBirdStatus.Verify => "CIPHERBIRD_E_VERIFY",
        CipherBirdStatus.Format => "CIPHERBIRD_E_FORMAT",
        CipherBirdStatus.Unavailable => "CIPHERBIRD_E_UNAVAILABLE",
        CipherBirdStatus.NoMemory => "CIPHERBIRD_E_NOMEM",
        CipherBirdStatus.Buffer => "CIPHERBIRD_E_BUFFER",
        CipherBirdStatus.State => "CIPHERBIRD_E_STATE",
        CipherBirdStatus.Io => "CIPHERBIRD_E_IO",
        CipherBirdStatus.Limit => "CIPHERBIRD_E_LIMIT",
        CipherBirdStatus.Failed => "CIPHERBIRD_E_FAILED",
        CipherBirdStatus.Internal => "CIPHERBIRD_E_INTERNAL",
        _ => "CIPHERBIRD_E_UNKNOWN",
    };

    private static string Describe(CipherBirdStatus status, string message)
    {
        if (string.IsNullOrEmpty(message)) return $"cipherbird: {NameOf(status)}";
        var chars = message.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
            if (chars[i] < 0x20 || chars[i] > 0x7e) chars[i] = '?';
        return new string(chars);
    }
}
