/// The status codes of the engine's C ABI (`CryptoStatus`), as carried by
/// `CipherBirdException.status`. A newer engine may add codes; treat an
/// unknown nonzero code as a failure.
abstract final class CipherBirdStatus {
  /// Success.
  static const int ok = 0;

  /// An argument is wrong: a key or nonce of the wrong size, a value out of
  /// range, an unknown selector or format name.
  static const int argument = 1;

  /// A check did not hold: a signature, MAC or proof is invalid, AEAD
  /// authentication failed, a passphrase or key is wrong, a token was
  /// rejected.
  static const int verify = 2;

  /// Input is malformed: bad magic or version, truncated, not canonical.
  static const int format = 3;

  /// The feature is not in this build profile, or the platform lacks it.
  static const int unavailable = 4;

  /// An allocation failed.
  static const int noMemory = 5;

  /// A caller-provided buffer is too small.
  static const int buffer = 6;

  /// A handle is in the wrong state, or the engine is not initialized.
  static const int state = 7;

  /// A file could not be read or written.
  static const int io = 8;

  /// A size, counter or capacity limit was exceeded.
  static const int limit = 9;

  /// The operation failed for another reason; the message says which.
  static const int failed = 10;

  /// An unexpected internal error.
  static const int internal = 11;

  static const List<String> _names = [
    'CIPHERBIRD_OK',
    'CIPHERBIRD_E_ARGUMENT',
    'CIPHERBIRD_E_VERIFY',
    'CIPHERBIRD_E_FORMAT',
    'CIPHERBIRD_E_UNAVAILABLE',
    'CIPHERBIRD_E_NOMEM',
    'CIPHERBIRD_E_BUFFER',
    'CIPHERBIRD_E_STATE',
    'CIPHERBIRD_E_IO',
    'CIPHERBIRD_E_LIMIT',
    'CIPHERBIRD_E_FAILED',
    'CIPHERBIRD_E_INTERNAL',
  ];

  /// The C name of [status], such as `CIPHERBIRD_E_VERIFY`, or
  /// `CIPHERBIRD_E_UNKNOWN` for a code this binding does not know.
  static String nameOf(int status) => status >= 0 && status < _names.length
      ? _names[status]
      : 'CIPHERBIRD_E_UNKNOWN';
}
