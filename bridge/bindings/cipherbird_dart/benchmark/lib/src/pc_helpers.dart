import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:pointycastle/export.dart' as pc;

/// A PointyCastle AES-256-GCM cipher keyed with [key] and [nonce], no AAD.
pc.GCMBlockCipher pcGcm(
  Uint8List key,
  Uint8List nonce, {
  required bool encrypt,
}) => pc.GCMBlockCipher(pc.AESEngine())
  ..init(encrypt, pc.AEADParameters(pc.KeyParameter(key), 128, nonce, _none));

/// A PointyCastle ChaCha20-Poly1305 (RFC 8439) cipher, no AAD.
pc.ChaCha20Poly1305 pcChacha(
  Uint8List key,
  Uint8List nonce, {
  required bool encrypt,
}) => pc.ChaCha20Poly1305(pc.ChaCha7539Engine(), pc.Poly1305())
  ..init(encrypt, pc.AEADParameters(pc.KeyParameter(key), 128, nonce, _none));

/// Runs [input] through [cipher] to the end: the bytes and, on
/// encryption, the tag. PointyCastle's own `process` skips `doFinal` for
/// ChaCha20-Poly1305, leaving out the last partial block and the tag.
Uint8List pcFinish(pc.AEADCipher cipher, Uint8List input) {
  final out = Uint8List(cipher.getOutputSize(input.length));
  final len = cipher.processBytes(input, 0, input.length, out, 0);
  final total = len + cipher.doFinal(out, len);
  return total == out.length ? out : Uint8List.sublistView(out, 0, total);
}

/// A deterministic (RFC 6979, HMAC-SHA-256) ECDSA signer that hashes the
/// message with [digest] first, or signs it as given when null.
pc.ECDSASigner pcEcdsa(pc.Digest? digest) =>
    pc.ECDSASigner(digest, pc.HMac(pc.SHA256Digest(), 64));

/// The key pair on [curve] whose secret scalar is the 32 bytes [secret]
/// read big-endian, reduced modulo the group order.
(pc.ECPrivateKey, pc.ECPublicKey) pcKeyPair(String curve, Uint8List secret) {
  final domain = pc.ECDomainParameters(curve);
  final d = BigInt.parse(hex(secret), radix: 16) % domain.n;
  return (pc.ECPrivateKey(d, domain), pc.ECPublicKey(domain.G * d, domain));
}

/// A PointyCastle Argon2id generator with bench/README.md's parameters.
pc.Argon2BytesGenerator pcArgon2(
  Uint8List salt, {
  required int iterations,
  required int memoryKiB,
}) => pc.Argon2BytesGenerator()
  ..init(
    pc.Argon2Parameters(
      pc.Argon2Parameters.ARGON2_id,
      salt,
      desiredKeyLength: 32,
      iterations: iterations,
      memory: memoryKiB,
    ),
  );

final _none = Uint8List(0);
