import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/flows/flow_stack.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:pointycastle/export.dart' as pc;

/// PointyCastle in pure Dart. It has no Ed25519 and no ML-KEM.
final class PointyCastleFlowStack implements FlowStack {
  /// A stack with a fresh P-256 key.
  PointyCastleFlowStack() : _keys = pcKeyPair('secp256r1', freshBytes(32));

  static const _nonce = 12;

  final (pc.ECPrivateKey, pc.ECPublicKey) _keys;

  @override
  String get lib => 'pointycastle';

  @override
  Set<String> get missing => const {
    'flow-signed-message',
    'flow-pq-message',
    'flow-encrypted-backup',
  };

  @override
  Uint8List derive(Uint8List salt) => pcArgon2(
    salt,
    iterations: argonIterations,
    memoryKiB: argonMemoryKiB,
  ).process(utf8.encode(argonPassword));

  @override
  Uint8List seal(Uint8List key, Uint8List message) {
    final nonce = freshBytes(_nonce);
    final box = pcGcm(key, nonce, encrypt: true).process(message);
    return Uint8List(_nonce + box.length)
      ..setAll(0, nonce)
      ..setAll(_nonce, box);
  }

  @override
  Uint8List open(Uint8List key, Uint8List sealed) => pcGcm(
    key,
    Uint8List.sublistView(sealed, 0, _nonce),
    encrypt: false,
  ).process(Uint8List.sublistView(sealed, _nonce));

  @override
  Uint8List sha256(Uint8List message) => pc.SHA256Digest().process(message);

  @override
  Uint8List sign(Uint8List _) => throw UnsupportedError('no Ed25519');

  @override
  bool verify(Uint8List _, Uint8List _) => throw UnsupportedError('no Ed25519');

  @override
  (Uint8List, Uint8List) encaps() => throw UnsupportedError('no ML-KEM');

  @override
  Uint8List decaps(Uint8List _) => throw UnsupportedError('no ML-KEM');

  @override
  bool tokenRoundTrip(Uint8List token) {
    final (secret, public) = _keys;
    final signer = pcEcdsa(pc.SHA256Digest())
      ..init(true, pc.PrivateKeyParameter<pc.ECPrivateKey>(secret));
    final signature = signer.generateSignature(token) as pc.ECSignature;
    final verifier = pcEcdsa(pc.SHA256Digest())
      ..init(false, pc.PublicKeyParameter<pc.ECPublicKey>(public));
    return verifier.verifySignature(token, signature);
  }
}
