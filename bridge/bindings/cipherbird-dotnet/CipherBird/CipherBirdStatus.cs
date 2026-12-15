namespace CipherBirdNet;

/// <summary>
/// The status codes of the engine's C ABI (CIPHERBIRD_OK and the
/// CIPHERBIRD_E_* codes of cipherbird_c.h). A
/// <see cref="CipherBirdException"/> carries one in
/// <see cref="CipherBirdException.Status"/>; a newer engine may report a code
/// not listed here, which is still a failure.
/// </summary>
public enum CipherBirdStatus
{
    /// <summary>Success.</summary>
    Ok = 0,
    /// <summary>An argument is wrong: a key or nonce of the wrong size, a value out of range, an unknown selector.</summary>
    Argument = 1,
    /// <summary>A check did not hold: a bad signature, MAC or tag, a wrong key or passphrase, a rejected token.</summary>
    Verify = 2,
    /// <summary>Input is malformed: bad magic or version, truncated, not canonical.</summary>
    Format = 3,
    /// <summary>The feature is not in this engine's build profile, or the platform lacks it.</summary>
    Unavailable = 4,
    /// <summary>An allocation failed.</summary>
    NoMemory = 5,
    /// <summary>A caller-provided buffer is too small.</summary>
    Buffer = 6,
    /// <summary>A handle is in the wrong state, or the engine is not initialized.</summary>
    State = 7,
    /// <summary>A file could not be read or written.</summary>
    Io = 8,
    /// <summary>A size, counter or capacity limit was exceeded.</summary>
    Limit = 9,
    /// <summary>The operation failed for another reason; the message says which.</summary>
    Failed = 10,
    /// <summary>An unexpected internal error.</summary>
    Internal = 11,
}
