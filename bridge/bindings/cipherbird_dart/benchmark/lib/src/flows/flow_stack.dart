import 'dart:async';
import 'dart:typed_data';

/// What a library offers for the flow-* workflows of bench/README.md.
/// The names in [missing] are workflows it cannot run.
abstract interface class FlowStack {
  /// The library's record name.
  String get lib;

  /// The workflows left out for this library.
  Set<String> get missing;

  /// Argon2id of the benchmark password with bench/README.md's parameters.
  FutureOr<Uint8List> derive(Uint8List salt);

  /// AES-256-GCM encryption under a fresh random nonce.
  FutureOr<Uint8List> seal(Uint8List key, Uint8List message);

  /// Decrypts and verifies the output of [seal].
  FutureOr<Uint8List> open(Uint8List key, Uint8List sealed);

  /// The SHA-256 digest of [message].
  Uint8List sha256(Uint8List message);

  /// An Ed25519 signature.
  FutureOr<Uint8List> sign(Uint8List message);

  /// Whether an Ed25519 signature holds.
  FutureOr<bool> verify(Uint8List message, Uint8List signature);

  /// A fresh key for the recipient: the ciphertext and the shared secret.
  FutureOr<(Uint8List, Uint8List)> encaps();

  /// The shared secret of a ciphertext.
  FutureOr<Uint8List> decaps(Uint8List ciphertext);

  /// Signs with ECDSA P-256 and verifies the result.
  FutureOr<bool> tokenRoundTrip(Uint8List token);
}
