import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/flows/flow_stack.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';

/// CipherBird through the Dart binding.
final class CipherBirdFlowStack implements FlowStack {
  /// A stack calling [_lib] with fresh keys.
  CipherBirdFlowStack(this._lib)
    : _ed = _lib.ed25519Keygen(),
      _kem = _lib.hybridKemKeygen(),
      _p256 = _lib.p256GenerateKey();

  final CipherBird _lib;
  final KeyPairResult _ed;
  final KeyPairResult _kem;
  final KeyPairResult _p256;

  @override
  String get lib => 'cipherbird';

  @override
  Set<String> get missing => const {};

  @override
  Uint8List derive(Uint8List salt) =>
      _lib.argon2idDerive(argonPassword, salt, ops: argonIterations);

  @override
  Uint8List seal(Uint8List key, Uint8List message) =>
      _lib.aes256gcmEncrypt(message, key);

  @override
  Uint8List open(Uint8List key, Uint8List sealed) =>
      _lib.aes256gcmDecrypt(sealed, key);

  @override
  Uint8List sha256(Uint8List message) => _lib.sha256(message);

  @override
  Uint8List sign(Uint8List message) => _lib.ed25519Sign(message, _ed.secretKey);

  @override
  bool verify(Uint8List message, Uint8List signature) =>
      _lib.ed25519Verify(message, signature, _ed.publicKey);

  @override
  (Uint8List, Uint8List) encaps() => _lib.hybridKemEncapsulate(_kem.publicKey);

  @override
  Uint8List decaps(Uint8List ciphertext) =>
      _lib.hybridKemDecapsulate(ciphertext, _kem.secretKey);

  @override
  bool tokenRoundTrip(Uint8List token) => _lib.p256Verify(
    _p256.publicKey,
    token,
    _lib.p256Sign(_p256.secretKey, token),
  );
}
