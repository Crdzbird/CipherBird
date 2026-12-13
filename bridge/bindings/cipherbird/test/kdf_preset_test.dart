// The vault's KdfPreset.withoutArgon2: no per-message Argon2id.
import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;

  test(
    'a vault without per-message Argon2id round-trips and binds the aad',
    () {
      final vault = lib.vaultCreate(
        lib.randomBytes(32),
        kdfPreset: KdfPreset.withoutArgon2,
      );
      final pkt = lib.vaultSeal(vault, Uint8List.fromList([1, 2, 3]), 'ctx');
      expect(lib.vaultOpen(vault, pkt, 'ctx'), [1, 2, 3]);
      expect(() => lib.vaultOpen(vault, pkt, 'other'), throwsA(anything));
      lib.vaultFree(vault);
    },
  );

  test('a short master key is refused without Argon2id', () {
    expect(
      () => lib.vaultCreate(
        lib.randomBytes(16),
        kdfPreset: KdfPreset.withoutArgon2,
      ),
      throwsA(anything),
    );
  });

  test('the preset values match the C ABI', () {
    expect(KdfPreset.values.map((p) => p.value), [0, 1, 2]);
  });
}
