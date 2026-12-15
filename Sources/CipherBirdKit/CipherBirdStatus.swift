import CipherBird

/// A status code of the C ABI v4 (`CryptoStatus`), as carried by
/// ``CipherBirdError/status``.
///
/// A newer engine may add codes, so this is a struct with named constants
/// rather than a closed enum; compare with `==` or match in a `switch`, and
/// treat an unknown code as a failure.
public struct CipherBirdStatus: RawRepresentable, Hashable, Sendable {
    /// The `CIPHERBIRD_OK` or `CIPHERBIRD_E_*` value.
    public let rawValue: Int32

    /// The status with the given C value.
    ///
    /// - Parameter rawValue: A `CIPHERBIRD_OK` or `CIPHERBIRD_E_*` value.
    public init(rawValue: Int32) {
        self.rawValue = rawValue
    }

    /// `CIPHERBIRD_OK`: success. A thrown error never carries it.
    public static let ok = CipherBirdStatus(rawValue: CIPHERBIRD_OK)

    /// `CIPHERBIRD_E_ARGUMENT`: an argument is wrong, such as a key of the
    /// wrong size, a value out of range or an unknown selector.
    public static let argument = CipherBirdStatus(rawValue: CIPHERBIRD_E_ARGUMENT)

    /// `CIPHERBIRD_E_VERIFY`: a check did not hold: a bad signature, MAC or
    /// AEAD tag, a wrong key or passphrase. Decryption reports this.
    public static let verify = CipherBirdStatus(rawValue: CIPHERBIRD_E_VERIFY)

    /// `CIPHERBIRD_E_FORMAT`: input is malformed: magic, version, length or
    /// encoding.
    public static let format = CipherBirdStatus(rawValue: CIPHERBIRD_E_FORMAT)

    /// `CIPHERBIRD_E_UNAVAILABLE`: the family is not in this engine build, or
    /// the platform lacks it (see ``CipherBird/features``).
    public static let unavailable = CipherBirdStatus(rawValue: CIPHERBIRD_E_UNAVAILABLE)

    /// `CIPHERBIRD_E_NOMEM`: an allocation failed.
    public static let noMemory = CipherBirdStatus(rawValue: CIPHERBIRD_E_NOMEM)

    /// `CIPHERBIRD_E_BUFFER`: a caller buffer is too small.
    public static let buffer = CipherBirdStatus(rawValue: CIPHERBIRD_E_BUFFER)

    /// `CIPHERBIRD_E_STATE`: an object is in the wrong state, such as a
    /// stream that already ended, or the engine is not initialized.
    public static let state = CipherBirdStatus(rawValue: CIPHERBIRD_E_STATE)

    /// `CIPHERBIRD_E_IO`: a file could not be read or written.
    public static let io = CipherBirdStatus(rawValue: CIPHERBIRD_E_IO)

    /// `CIPHERBIRD_E_LIMIT`: a size, counter or capacity limit was exceeded.
    public static let limit = CipherBirdStatus(rawValue: CIPHERBIRD_E_LIMIT)

    /// `CIPHERBIRD_E_FAILED`: the operation failed for another reason; the
    /// message says which.
    public static let failed = CipherBirdStatus(rawValue: CIPHERBIRD_E_FAILED)

    /// `CIPHERBIRD_E_INTERNAL`: an unexpected internal error.
    public static let `internal` = CipherBirdStatus(rawValue: CIPHERBIRD_E_INTERNAL)

    /// The C name of the status, such as `CIPHERBIRD_E_VERIFY`, or
    /// `CIPHERBIRD_E_UNKNOWN` for a code the engine does not define.
    public var name: String { String(cString: cipherbird_status_name(rawValue)) }
}
