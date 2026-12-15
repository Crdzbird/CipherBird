import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;

/// Checks that the three Argon2id implementations derive the same key at
/// the timed parameters, which proves the parameters mean the same work.
/// CipherBird runs at its default memory, 64 MiB, with one lane.
Future<void> checkArgon2(CipherBird lib) async {
  final salt = freshBytes(16);
  final password = Uint8List.fromList(utf8.encode(argonPassword));
  final want = lib.argon2idDerive(argonPassword, salt, ops: argonIterations);
  final fromPc = pcArgon2(
    salt,
    iterations: argonIterations,
    memoryKiB: argonMemoryKiB,
  ).process(password);
  ensureSame(fromPc, want, 'pointycastle argon2id');
  final derived = await cg.Argon2id(
    memory: argonMemoryKiB,
    parallelism: 1,
    iterations: argonIterations,
    hashLength: 32,
  ).deriveKey(secretKey: cg.SecretKey(password), nonce: salt);
  ensureSame(await derived.extractBytes(), want, 'cryptography argon2id');
}
