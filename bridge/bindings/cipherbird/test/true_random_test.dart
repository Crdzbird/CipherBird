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
    final a = lib.trueRandomBytes(32);
    final b = lib.rng.trueBytes(48);
    expect(a, hasLength(32));
    expect(b, hasLength(48));
    expect(a, isNot(b.sublist(0, 32)));
    expect(lib.rng.trueAvailable, isTrue);
  });

  test('true random refuses an empty or oversized request', () {
    expect(() => lib.trueRandomBytes(0), throwsA(isA<CipherBirdException>()));
    expect(
      () => lib.trueRandomBytes(65537),
      throwsA(isA<CipherBirdException>()),
    );
  });
}
