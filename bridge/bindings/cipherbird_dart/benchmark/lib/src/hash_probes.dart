import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/probe.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart' as cg;
import 'package:pointycastle/export.dart' as pc;

/// The digest and MAC probes the comparison table does not cover.
List<Probe> hashProbes(CipherBird lib) => [
  for (final size in [64, 1024]) ..._sha256(lib, freshBytes(size)),
  for (final size in [1024, 1 << 20]) ..._sha512(lib, freshBytes(size)),
  for (final size in [1024, 1 << 20]) ..._blake2b(lib, freshBytes(size)),
  ..._hmac(lib, freshBytes(1024), freshBytes(32)),
];

List<Probe> _sha256(CipherBird lib, Uint8List m) {
  final d = pc.SHA256Digest();
  final cgHash = cg.Sha256();
  return [
    syncProbe('cipherbird', 'sha256', m.length, () => lib.sha256(m)),
    syncProbe('pointycastle', 'sha256', m.length, () => d.process(m)),
    asyncProbe('cryptography', 'sha256', m.length, () => cgHash.hash(m)),
    syncProbe('crypto', 'sha256', m.length, () => crypto.sha256.convert(m)),
  ];
}

List<Probe> _sha512(CipherBird lib, Uint8List m) {
  final d = pc.SHA512Digest();
  final cgHash = cg.Sha512();
  return [
    syncProbe('cipherbird', 'sha512', m.length, () => lib.sha512(m)),
    syncProbe('pointycastle', 'sha512', m.length, () => d.process(m)),
    asyncProbe('cryptography', 'sha512', m.length, () => cgHash.hash(m)),
    syncProbe('crypto', 'sha512', m.length, () => crypto.sha512.convert(m)),
  ];
}

List<Probe> _blake2b(CipherBird lib, Uint8List m) {
  final d = pc.Blake2bDigest(digestSize: 32);
  final cgHash = cg.Blake2b(hashLengthInBytes: 32);
  const op = 'blake2b-256';
  return [
    syncProbe('cipherbird', op, m.length, () => lib.blake2bKeyed(m)),
    syncProbe('pointycastle', op, m.length, () => d.process(m)),
    asyncProbe('cryptography', op, m.length, () => cgHash.hash(m)),
  ];
}

List<Probe> _hmac(CipherBird lib, Uint8List m, Uint8List key) {
  final pcMac = pc.HMac(pc.SHA256Digest(), 64)..init(pc.KeyParameter(key));
  final cgMac = cg.Hmac.sha256();
  final cgKey = cg.SecretKey(key);
  final dartMac = crypto.Hmac(crypto.sha256, key);
  const op = 'hmac-sha256';
  return [
    syncProbe('cipherbird', op, m.length, () => lib.hmacSha256(m, key)),
    syncProbe('pointycastle', op, m.length, () => pcMac.process(m)),
    asyncProbe(
      'cryptography',
      op,
      m.length,
      () => cgMac.calculateMac(m, secretKey: cgKey),
    ),
    syncProbe('crypto', op, m.length, () => dartMac.convert(m)),
  ];
}
