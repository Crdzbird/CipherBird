import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_benchmark/src/probe.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;

/// The Argon2id probes: 32 bytes at t=3, m=64 MiB, p=1, 16-byte salt.
/// CipherBird runs at its default memory, 64 MiB, with one lane.
List<Probe> argonProbes(CipherBird lib) {
  final salt = freshBytes(16);
  final password = Uint8List.fromList(utf8.encode(argonPassword));
  final kdf = cg.Argon2id(
    memory: argonMemoryKiB,
    parallelism: 1,
    iterations: argonIterations,
    hashLength: 32,
  );
  return [
    syncProbe(
      'cipherbird',
      'argon2id',
      32,
      () => lib.argon2idDerive(argonPassword, salt, ops: argonIterations),
    ),
    syncProbe(
      'pointycastle',
      'argon2id',
      32,
      () => pcArgon2(
        salt,
        iterations: argonIterations,
        memoryKiB: argonMemoryKiB,
      ).process(password),
    ),
    asyncProbe(
      'cryptography',
      'argon2id',
      32,
      () => kdf.deriveKey(secretKey: cg.SecretKey(password), nonce: salt),
    ),
  ];
}
