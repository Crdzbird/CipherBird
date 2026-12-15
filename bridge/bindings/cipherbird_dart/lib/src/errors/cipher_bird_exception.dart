/// A failed engine call: the C ABI status code, its name and the engine's
/// message.
///
/// The engine reports every failure as one `CryptoStatus` code (the values
/// are on `CipherBirdStatus`) and a message for people and logs. Branch on
/// [status], not on the text of [message], which may change between
/// versions.
final class CipherBirdException implements Exception {
  /// The exception for [status], with its [statusName] (such as
  /// `CIPHERBIRD_E_VERIFY`) and the engine's [message].
  const factory CipherBirdException(
    int status,
    String statusName,
    String message,
  ) = CipherBirdException._;

  const CipherBirdException._(this.status, this.statusName, this.message);

  /// The C ABI status code, one of the `CipherBirdStatus` values or a code a
  /// newer engine added.
  final int status;

  /// The name of [status], such as `CIPHERBIRD_E_VERIFY`.
  final String statusName;

  /// What the engine said about the failure; plain ASCII, never secret.
  final String message;

  @override
  String toString() => 'CipherBirdException($statusName): $message';
}
