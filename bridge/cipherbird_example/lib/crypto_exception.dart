/// A failed engine call: the C ABI v4 status code (`CIPHERBIRD_E_*`), its
/// name and the engine's message from `cipherbird_last_error`.
final class CryptoException implements Exception {
  /// The failure with [status], [statusName] and [message].
  const factory CryptoException(int status, String statusName, String message) =
      CryptoException._;

  const CryptoException._(this.status, this.statusName, this.message);

  /// The status code, such as 2 for `CIPHERBIRD_E_VERIFY`.
  final int status;

  /// The status name, such as `CIPHERBIRD_E_VERIFY`.
  final String statusName;

  /// What the engine said about the failure.
  final String message;

  @override
  String toString() => 'CryptoException($statusName): $message';
}
