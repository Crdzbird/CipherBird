import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_benchmark/src/probe.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;

const int _mib = 1 << 20;

/// The AEAD probes the comparison table does not cover: XChaCha20 and
/// AES-256-GCM on small inputs, XChaCha20 of `cryptography` on 1 MiB
/// (the table's row times its IETF ChaCha20 there) and AES-256-GCM open.
List<Probe> aeadProbes(CipherBird lib) => [
  for (final size in [64, 1024, _mib]) ..._xchacha(lib, freshBytes(size)),
  for (final size in [64, 1024]) ..._aes(lib, freshBytes(size)),
  ..._aesOpen(lib, freshBytes(_mib)),
];

List<Probe> _xchacha(CipherBird lib, Uint8List m) {
  final key = freshBytes(32);
  final nonce = freshBytes(24);
  final cipher = cg.Xchacha20.poly1305Aead();
  final cgKey = cg.SecretKey(key);
  const op = 'xchacha20poly1305';
  return [
    if (m.length < _mib)
      syncProbe('cipherbird', op, m.length, () => lib.xchacha20Encrypt(m, key)),
    asyncProbe(
      'cryptography',
      op,
      m.length,
      () => cipher.encrypt(m, secretKey: cgKey, nonce: nonce),
    ),
  ];
}

List<Probe> _aes(CipherBird lib, Uint8List m) {
  final key = freshBytes(32);
  final nonce = freshBytes(12);
  final cipher = cg.AesGcm.with256bits();
  final cgKey = cg.SecretKey(key);
  const op = 'aes256gcm';
  return [
    syncProbe('cipherbird', op, m.length, () => lib.aes256gcmEncrypt(m, key)),
    syncProbe(
      'pointycastle',
      op,
      m.length,
      () => pcGcm(key, nonce, encrypt: true).process(m),
    ),
    asyncProbe(
      'cryptography',
      op,
      m.length,
      () => cipher.encrypt(m, secretKey: cgKey, nonce: nonce),
    ),
  ];
}

List<Probe> _aesOpen(CipherBird lib, Uint8List m) {
  final key = freshBytes(32);
  final nonce = freshBytes(12);
  final cipher = cg.AesGcm.with256bits();
  final cgKey = cg.SecretKey(key);
  final sealed = lib.aes256gcmEncrypt(m, key);
  final pcSealed = pcGcm(key, nonce, encrypt: true).process(m);
  final box = cg.SecretBox(
    pcSealed.sublist(0, m.length),
    nonce: nonce,
    mac: cg.Mac(pcSealed.sublist(m.length)),
  );
  const op = 'aes256gcm-open';
  return [
    syncProbe(
      'cipherbird',
      op,
      m.length,
      () => lib.aes256gcmDecrypt(sealed, key),
    ),
    syncProbe(
      'pointycastle',
      op,
      m.length,
      () => pcGcm(key, nonce, encrypt: false).process(pcSealed),
    ),
    asyncProbe(
      'cryptography',
      op,
      m.length,
      () => cipher.decrypt(box, secretKey: cgKey),
    ),
  ];
}
