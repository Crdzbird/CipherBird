import CipherBird
import Foundation

/// A failed CipherBird call: the C ABI v4 status and the engine's message.
///
/// Every throwing function in CipherBirdKit throws this type. Branch on
/// ``status``, never on the text of ``message``, which can change between
/// engine versions:
///
/// ```swift
/// do {
///     let plaintext = try CipherBird.xchacha20Decrypt(sealed, key: key)
/// } catch let error as CipherBirdError where error.status == .verify {
///     print("wrong key, or the message was altered")
/// }
/// ```
public struct CipherBirdError: Error, Sendable, Equatable {
    /// The status code, one of the ``CipherBirdStatus`` constants or a code a
    /// newer engine added.
    public let status: CipherBirdStatus

    /// What went wrong, in plain ASCII, for people and logs; never secret.
    /// For an engine failure this is `cipherbird_last_error()` read right
    /// after the call on the same thread.
    public let message: String

    /// An error with the given status and message.
    ///
    /// - Parameters:
    ///   - status: The status code.
    ///   - message: The description of the failure.
    public init(status: CipherBirdStatus, message: String) {
        self.status = status
        self.message = message
    }

    /// The error for an engine status, with the thread's last-error message.
    init(engineStatus: CryptoStatus) {
        self.init(status: CipherBirdStatus(rawValue: engineStatus), message: String(cString: cipherbird_last_error()))
    }

    /// The C name of ``status``, such as `CIPHERBIRD_E_VERIFY`.
    public var statusName: String { status.name }
}

extension CipherBirdError: CustomStringConvertible, LocalizedError {
    /// The status name and the message, such as
    /// `CIPHERBIRD_E_ARGUMENT: key must be 32 bytes`.
    public var description: String { "\(statusName): \(message)" }

    /// The same text as ``description``, for `localizedDescription`.
    public var errorDescription: String? { description }
}
