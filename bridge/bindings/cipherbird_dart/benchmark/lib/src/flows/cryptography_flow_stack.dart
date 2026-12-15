import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/flows/flow_stack.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';

/// `package:cryptography` in pure Dart. It has no ML-KEM, and no ECDSA
/// outside the browser.
final class CryptographyFlowStack implements FlowStack {
  CryptographyFlowStack._(this._pair, this._public);

  /// A stack with a fresh Ed25519 key.
  static Future<CryptographyFlowStack> create() async {
    final pair = await Ed25519().newKeyPair();
    return CryptographyFlowStack._(pair, await pair.extractPublicKey());
  }

  final SimpleKeyPair _pair;
  final SimplePublicKey _public;
  final _gcm = AesGcm.with256bits();
  final _ed = Ed25519();
  final _kdf = Argon2id(
    memory: argonMemoryKiB,
    parallelism: 1,
    iterations: argonIterations,
    hashLength: 32,
  );

  @override
  String get lib => 'cryptography';

  @override
  Set<String> get missing => const {'flow-pq-message', 'flow-token-es256'};

  @override
  Future<Uint8List> derive(Uint8List salt) async {
    final password = SecretKey(utf8.encode(argonPassword));
    final key = await _kdf.deriveKey(secretKey: password, nonce: salt);
    return Uint8List.fromList(await key.extractBytes());
  }

  @override
  Future<Uint8List> seal(Uint8List key, Uint8List message) async {
    final box = await _gcm.encrypt(message, secretKey: SecretKey(key));
    return box.concatenation();
  }

  @override
  Future<Uint8List> open(Uint8List key, Uint8List sealed) async {
    final box = SecretBox.fromConcatenation(
      sealed,
      nonceLength: 12,
      macLength: 16,
      copy: false,
    );
    final clear = await _gcm.decrypt(box, secretKey: SecretKey(key));
    return Uint8List.fromList(clear);
  }

  @override
  Uint8List sha256(Uint8List message) =>
      Uint8List.fromList(const DartSha256().hashSync(message).bytes);

  @override
  Future<Uint8List> sign(Uint8List message) async =>
      Uint8List.fromList((await _ed.sign(message, keyPair: _pair)).bytes);

  @override
  Future<bool> verify(Uint8List message, Uint8List signature) =>
      _ed.verify(message, signature: Signature(signature, publicKey: _public));

  @override
  (Uint8List, Uint8List) encaps() => throw UnsupportedError('no ML-KEM');

  @override
  Uint8List decaps(Uint8List _) => throw UnsupportedError('no ML-KEM');

  @override
  bool tokenRoundTrip(Uint8List _) => throw UnsupportedError('no P-256');
}
