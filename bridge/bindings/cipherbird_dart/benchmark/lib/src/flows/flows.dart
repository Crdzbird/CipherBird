import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:cipherbird_benchmark/src/flows/flow_stack.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';

const int _chunk = 64 * 1024;

/// The workflows of bench/README.md, written once for every [FlowStack];
/// bench/core/src/flows.hpp is the reference.
final class Flows {
  /// The workflows over [stack].
  Flows(this.stack);

  /// The library under test.
  final FlowStack stack;

  final Uint8List _key = freshBytes(32);
  final Uint8List _salt = freshBytes(16);

  /// Encrypt and sign, then verify and decrypt.
  Future<void> signedMessage(Uint8List message) async {
    final sealed = await stack.seal(_key, message);
    final signature = await stack.sign(sealed);
    ensure(await stack.verify(sealed, signature), 'flow-signed-message');
    _same(await stack.open(_key, sealed), message);
  }

  /// The same under a fresh key from a hybrid post-quantum KEM.
  Future<void> pqMessage(Uint8List message) async {
    final (ciphertext, key) = await stack.encaps();
    final sealed = await stack.seal(key, message);
    final signature = await stack.sign(sealed);
    ensure(await stack.verify(sealed, signature), 'flow-pq-message');
    _same(await stack.open(await stack.decaps(ciphertext), sealed), message);
  }

  /// Issue and verify an ES256 token.
  Future<void> token(Uint8List token) async =>
      ensure(await stack.tokenRoundTrip(token), 'flow-token-es256');

  /// Derive, encrypt, derive again, decrypt.
  Future<void> passwordFile(Uint8List file) async {
    final sealed = await stack.seal(await stack.derive(_salt), file);
    _same(await stack.open(await stack.derive(_salt), sealed), file);
  }

  /// Encrypt in chunks, hash and sign; then check and restore.
  Future<void> backup(Uint8List data) async {
    final chunks = data.length ~/ _chunk;
    final parts = BytesBuilder(copy: false);
    for (var i = 0; i < data.length; i += _chunk) {
      final part = Uint8List.sublistView(data, i, i + _chunk);
      parts.add(await stack.seal(_key, part));
    }
    final archive = parts.takeBytes();
    final signature = await stack.sign(stack.sha256(archive));
    final intact = await stack.verify(stack.sha256(archive), signature);
    ensure(intact, 'flow-encrypted-backup');
    final step = archive.length ~/ chunks;
    final restored = BytesBuilder(copy: false);
    for (var i = 0; i < archive.length; i += step) {
      final part = Uint8List.sublistView(archive, i, i + step);
      restored.add(await stack.open(_key, part));
    }
    _same(restored.takeBytes(), data);
  }

  /// The SHA-256 tree root of [leaves], 64 bytes each.
  Uint8List merkleRoot(Uint8List leaves) {
    var level = _hashPairs(leaves);
    while (level.length > 32) {
      level = _hashPairs(level);
    }
    return level;
  }

  Uint8List _hashPairs(Uint8List input) {
    final out = Uint8List(input.length ~/ 2);
    for (var i = 0; i < input.length; i += 64) {
      final block = Uint8List.sublistView(input, i, i + 64);
      out.setAll(i ~/ 2, stack.sha256(block));
    }
    return out;
  }

  void _same(Uint8List got, Uint8List want) => ensure(
    got.length == want.length && got.first == want.first,
    '${stack.lib} flow result',
  );
}
