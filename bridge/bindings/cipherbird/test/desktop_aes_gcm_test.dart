@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/pqc_vectors.dart';
import 'support/shipped_engine.dart';

/// AES-256-GCM through the engine named by CIPHERBIRD_LIBRARY: test cases 13
/// and 14 of the GCM specification (McGrew and Viega, zero key and IV)
/// decrypt, and encrypt then decrypt holds with and without AAD at sizes
/// around the block and buffer boundaries.
void main() {
  final lib = CipherBird.load(testedEngine())..init();
  const hex = PqcVectors.hex;
  final key = Uint8List(32);
  final iv = Uint8List(12);

  test('GCM test cases 13 and 14 decrypt', () {
    expect(lib.aes256gcmAvailable(), isTrue);
    final empty = Uint8List.fromList([
      ...iv,
      ...hex('530f8afbc74536b9a963b4f1c4cb738b'),
    ]);
    expect(lib.aes256gcmDecrypt(empty, key), isEmpty);
    final block = Uint8List.fromList([
      ...iv,
      ...hex('cea7403d4d606b6e074ec5d3baf39d18'),
      ...hex('d0d1c8a799996bf0265b98b5d48ab919'),
    ]);
    expect(lib.aes256gcmDecrypt(block, key), Uint8List(16));
    block[20] ^= 1;
    expect(() => lib.aes256gcmDecrypt(block, key), throwsException);
  });

  test('encrypt then decrypt, with and without AAD', () {
    final k = Uint8List.fromList(List.generate(32, (i) => i * 7));
    final aad = Uint8List.fromList(List.generate(40, (i) => 255 - i));
    for (final n in [0, 1, 15, 16, 17, 255, 256, 4096, 65537]) {
      final pt = Uint8List.fromList(List.generate(n, (i) => i * 31));
      for (final a in [null, aad]) {
        final box = lib.aes256gcmEncrypt(pt, k, a);
        expect(box.length, 12 + n + 16);
        expect(lib.aes256gcmDecrypt(box, k, a), pt, reason: 'n=$n aad=$a');
      }
    }
  });
}
