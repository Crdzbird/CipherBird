namespace CipherBirdNet;

/// <summary>
/// An error reported by the native engine or by recipe validation.
/// <see cref="Status"/> says what kind of failure it is, so callers can
/// branch on it (for example <see cref="CipherBirdStatus.Verify"/> for a
/// tampered ciphertext against <see cref="CipherBirdStatus.Argument"/> for a
/// key of the wrong size) instead of parsing the message.
/// </summary>
public sealed class CipherBirdException : Exception
{
    /// <summary>The engine status of the failure.</summary>
    public CipherBirdStatus Status { get; }

    /// <summary>The status as the C constant's name, such as "CIPHERBIRD_E_VERIFY".</summary>
    public string StatusName => NameOf(Status);

    /// <summary>A failure of kind <see cref="CipherBirdStatus.Failed"/> with the given message.</summary>
    public CipherBirdException(string message) : this(CipherBirdStatus.Failed, message) { }

    /// <summary>A failure with the given status and message.</summary>
    public CipherBirdException(CipherBirdStatus status, string message)
        : base(Describe(status, message)) => Status = status;

    /// <summary>The C constant's name for <paramref name="status"/>.</summary>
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

    /// <summary>The message in plain ASCII, or the status name when the engine gave none.</summary>
    private static string Describe(CipherBirdStatus status, string message)
    {
        if (string.IsNullOrEmpty(message)) return $"cipherbird: {NameOf(status)}";
        var chars = message.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
            if (chars[i] < 0x20 || chars[i] > 0x7e) chars[i] = '?';
        return new string(chars);
    }
}
