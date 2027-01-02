import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;

  test('true random bytes come in the length asked for and differ', () {
    if (!lib.trueRandomAvailable) {
      expect(
        () => lib.trueRandomBytes(32),
        throwsA(isA<CipherBirdException>()),
      );
      return;
    }
    expect(lib.rng.trueAvailable, isTrue);
    final Uint8List a;
    final Uint8List b;
    try {
      a = lib.trueRandomBytes(32);
      b = lib.rng.trueBytes(48);
    } on CipherBirdException catch (e) {
      expect(e.statusName, 'CIPHERBIRD_E_FAILED');
      expect(
        e.message,
        anyOf(contains('is not usable'), contains('failed its health tests')),
      );
      return;
    }
    expect(a, hasLength(32));
    expect(b, hasLength(48));
    expect(a, isNot(b.sublist(0, 32)));
  });

  test('true random refuses an empty or oversized request', () {
    expect(() => lib.trueRandomBytes(0), throwsA(isA<CipherBirdException>()));
    expect(
      () => lib.trueRandomBytes(65537),
      throwsA(isA<CipherBirdException>()),
    );
  });
}
