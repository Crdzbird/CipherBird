/// Minimal Dart FFI bindings for the CipherBird C ABI v4, enough to prove
/// the bridge works end to end on every platform. The engine comes from the
/// process on iOS (the static archive of CipherBird.xcframework is linked
/// into the app), `libcipherbird_c.so` on Android and Linux, and
/// `libcipherbird_c.dylib` on macOS. The full surface is the `cipherbird`
/// plugin in bridge/bindings/cipherbird.
library;

import 'dart:ffi';
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'crypto_buffer.dart';
import 'crypto_exception.dart';

export 'crypto_exception.dart';

part 'cipherbird_ffi/native_calls.dart';
part 'cipherbird_ffi/marshal.dart';

/// The handful of engine calls this example shows, as static methods.
abstract final class CipherBird {
  /// Initialises the engine. Call once at startup.
  static void init() => _check(_init());

  /// Version string baked into the native library.
  static String version() => _version().toDartString();

  /// BLAKE2b-512 hash of [msg]: a 64-byte digest.
  static Uint8List blake2b(Uint8List msg) => _withNative([
    msg,
  ], (p) => _bytes((out) => _blake2b(p[0], msg.length, nullptr, 0, out)));

  /// A fresh 32-byte symmetric key.
  static Uint8List symKeygen() => _bytes(_symKeygen);

  /// XChaCha20-Poly1305 encrypt: nonce(24) || ciphertext || MAC(16).
  static Uint8List xchaEncrypt(
    Uint8List plaintext,
    Uint8List key, {
    Uint8List? aad,
  }) => _aead(_xchaEncrypt, plaintext, key, aad ?? Uint8List(0));

  /// XChaCha20-Poly1305 decrypt; throws a [CryptoException] with status
  /// `CIPHERBIRD_E_VERIFY` when the ciphertext does not authenticate.
  static Uint8List xchaDecrypt(
    Uint8List ciphertext,
    Uint8List key, {
    Uint8List? aad,
  }) => _aead(_xchaDecrypt, ciphertext, key, aad ?? Uint8List(0));

  /// Constant-time equality check.
  static bool secureEqual(Uint8List a, Uint8List b) => _withNative([a, b], (p) {
    final status = _secEqual(p[0], a.length, p[1], b.length);
    if (status == _verifyFailed) {
      return false;
    }
    _check(status);
    return true;
  });

  static Uint8List _aead(
    _AeadDart fn,
    Uint8List data,
    Uint8List key,
    Uint8List aad,
  ) => _withNative(
    [data, key, aad],
    (p) => _bytes(
      (out) => fn(p[0], data.length, p[1], key.length, p[2], aad.length, out),
    ),
  );
}

/// Hex encoding helper.
String toHex(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
