@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/pqc_vectors.dart';
import 'support/shipped_engine.dart';

/// Known answers through the engine named by CIPHERBIRD_LIBRARY (on Linux
/// and Windows CI, the engine built for that runner): SHA-256 (FIPS 180-4),
/// RFC 4231 case 6, BLAKE3's test_vectors.json, RFC 8032 test 1, and NIST
/// ACVP ML-KEM-768 and ML-DSA-65 from tests/vectors/pqc_kat_vectors.hpp.
void main() {
  final lib = CipherBird.load(testedEngine())..init();
  const hex = PqcVectors.hex;
  final vectors = PqcVectors.fromRepository();
  Uint8List text(String s) => Uint8List.fromList(utf8.encode(s));

  test('SHA-256, HMAC-SHA256 and BLAKE3', () {
    expect(
      lib.sha256(text('abc')),
      hex('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'),
    );
    final key = Uint8List(131)..fillRange(0, 131, 0xaa);
    final msg = text('Test Using Larger Than Block-Size Key - Hash Key First');
    final mac = lib.hmacSha256(msg, key);
    expect(
      mac,
      hex('60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'),
    );
    expect(lib.hmacSha256Verify(msg, mac, key), isTrue);
    expect(lib.hmacSha256Verify(text('x'), mac, key), isFalse);
    expect(
      lib.blake3(Uint8List(0)),
      hex('af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'),
    );
  });

  test('Ed25519 RFC 8032 test 1', () {
    final kp = lib.ed25519KeygenFromSeed(
      hex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),
    );
    expect(
      kp.publicKey,
      hex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
    );
    final sig = lib.ed25519Sign(Uint8List(0), kp.secretKey);
    expect(
      sig,
      hex(
        'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
        '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
      ),
    );
    expect(lib.ed25519Verify(Uint8List(1), sig, kp.publicKey), isFalse);
  });

  test('ML-KEM-768 decapsulation, NIST ACVP', () {
    final cases = vectors.table('ml_kem_768_decap');
    expect(cases, hasLength(3));
    for (final (_, [dk, c, k]) in cases) {
      expect(lib.mlKemDecapsulate(c, dk, MlKemLevel.level768), k);
    }
  });

  test('ML-DSA-65 signature verification, NIST ACVP (empty context)', () {
    final cases = vectors
        .table('ml_dsa_65_sigver')
        .where((v) => v.$2[2].isEmpty);
    expect(cases, isNotEmpty);
    for (final ([_, verdict, ...], [pk, msg, _, sig]) in cases) {
      expect(
        lib.mlDsaVerify(msg, sig, pk, MlDsaLevel.level65),
        verdict == 'true',
      );
    }
  });
}
