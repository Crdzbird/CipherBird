import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;

  test('the ABI version matches the version string', () {
    final parts = lib.version().split('.').map(int.parse).toList();
    expect(parts, hasLength(3));
    expect(lib.abiVersion() >> 16, parts[0]);
    expect(lib.abiVersion() & 0xFFFF, parts[1]);
  });

  test('the features list what the engine can do', () {
    final features = lib.features();
    expect(features, contains(EngineFeature.classic));
    expect(features, isNot(contains(EngineFeature.testHooks)));
    expect(features.contains(EngineFeature.p256), lib.p256Available());
    expect(features.contains(EngineFeature.fips), isFalse);
  });

  test('every feature has its own bit', () {
    final bits = EngineFeature.values.map((f) => f.bit).toSet();
    expect(bits, hasLength(EngineFeature.values.length));
    for (final b in bits) {
      expect(b & (b - 1), 0);
    }
  });
}
