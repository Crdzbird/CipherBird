import 'dart:math';
import 'dart:typed_data';

final _rng = Random.secure();

/// [n] fresh random bytes, made outside any timed loop.
Uint8List freshBytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rng.nextInt(256)));

/// The password every Argon2id probe and check derives from.
const argonPassword = 'correct horse battery staple';

/// Argon2id time cost of bench/README.md.
const argonIterations = 3;

/// Argon2id memory of bench/README.md in KiB.
const argonMemoryKiB = 65536;
