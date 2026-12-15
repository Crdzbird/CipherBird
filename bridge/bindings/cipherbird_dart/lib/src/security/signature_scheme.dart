part of '../cipher_bird.dart';

/// How a [CipherBirdRecipe] signs and verifies the plaintext.
///
/// Subclass it for another signature algorithm. A scheme that only holds a
/// public key should throw from [sign]. The signature is always applied to the
/// plaintext BEFORE encryption, so it travels confidentially.
abstract class SignatureScheme {
  /// Lets subclasses be const.
  const SignatureScheme();

  /// Identifier recorded in the envelope header. Built-ins use 1 and 2; custom
  /// schemes must use 128 to 255. Verification requires a scheme with the same id.
  int get id;

  /// Short name for `CipherBirdRecipe.describe`.
  String get label;

  /// Sign [message].
  Uint8List sign(CipherBird lib, Uint8List message);

  /// Verify [signature] over [message]. Must return false, never throw
  /// through, on a bad signature.
  bool verify(CipherBird lib, Uint8List message, Uint8List signature);
}
