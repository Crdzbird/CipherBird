import 'dart:math';
import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/bank_rows.dart';
import 'package:cipherbird_benchmark/src/benchmark_table.dart';
import 'package:cipherbird_benchmark/src/budget.dart';
import 'package:cipherbird_benchmark/src/hash_rows.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_benchmark/src/slow_rows.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;
import 'package:pointycastle/export.dart' as pc;

/// Runs the comparison suite against [lib], timing each cell under
/// [budget], and returns the finished table.
Future<BenchmarkTable> runSuite(
  CipherBird lib, {
  required String label,
  required void Function(String line) log,
  Map<String, double> previous = const {},
  String previousLabel = '1.1.0',
  bool bank = true,
  Budget budget = Budget.full,
}) async {
  final rng = Random(7);
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => rng.nextInt(256)));
  final mib = bytes(1 << 20);
  final kib = bytes(1024);
  final key = bytes(32);
  final nonce12 = bytes(12);
  final salt = bytes(16);
  final table = BenchmarkTable(
    [label, 'pointycastle', 'cryptography', 'crypto'],
    log: log,
    previous: previous,
    previousLabel: previousLabel,
    budget: budget,
  );
  pc.AEADParameters<pc.KeyParameter> aead() =>
      pc.AEADParameters(pc.KeyParameter(key), 128, nonce12, Uint8List(0));
  final cgAes = cg.AesGcm.with256bits();
  final cgChacha = cg.Chacha20.poly1305Aead();
  final cgKey = cg.SecretKey(key);
  final ed = cg.Ed25519();
  final edPair = await ed.newKeyPair();
  final x = cg.X25519();
  final xPair = await x.newKeyPair();
  final xPeer = await (await x.newKeyPair()).extractPublicKey();
  final edKeys = lib.ed25519Keygen();
  final xKeys = lib.x25519Keygen();
  final xPeerKeys = lib.x25519Keygen();
  final edSig = lib.ed25519Sign(kib, edKeys.secretKey);
  final cgSig = await ed.sign(kib, keyPair: edPair);
  const passphrase = 'correct horse battery staple';

  await addHashRows(table, lib, mib: mib);
  await table.row('XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB', [
    () async => lib.xchacha20Encrypt(mib, key),
    () async => pcFinish(pcChacha(key, nonce12, encrypt: true), mib),
    () => cgChacha.encrypt(mib, secretKey: cgKey, nonce: nonce12),
    null,
  ], size: 1 << 20);
  await table.row('AES-256-GCM encrypt, 1 MiB', [
    () async => lib.aes256gcmEncrypt(mib, key),
    () async =>
        (pc.GCMBlockCipher(pc.AESEngine())..init(true, aead())).process(mib),
    () => cgAes.encrypt(mib, secretKey: cgKey, nonce: nonce12),
    null,
  ], size: 1 << 20);
  await table.row('Ed25519 sign, 1 KiB', [
    () async => lib.ed25519Sign(kib, edKeys.secretKey),
    null,
    () => ed.sign(kib, keyPair: edPair),
    null,
  ]);
  await table.row('Ed25519 verify, 1 KiB', [
    () async => lib.ed25519Verify(kib, edSig, edKeys.publicKey),
    null,
    () => ed.verify(kib, signature: cgSig),
    null,
  ]);
  await table.row('X25519 shared secret', [
    () async => lib.x25519SharedSecret(xKeys.secretKey, xPeerKeys.publicKey),
    null,
    () => x.sharedSecretKey(keyPair: xPair, remotePublicKey: xPeer),
    null,
  ]);
  await addSlowRows(table, lib, salt: salt, passphrase: passphrase);
  if (bank) {
    await addBankRows(table, lib, kib: kib);
  }
  return table;
}
