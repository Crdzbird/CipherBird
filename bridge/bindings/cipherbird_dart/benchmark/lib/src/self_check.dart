import 'package:cipherbird_benchmark/src/aead_checks.dart';
import 'package:cipherbird_benchmark/src/argon_checks.dart';
import 'package:cipherbird_benchmark/src/hash_checks.dart';
import 'package:cipherbird_benchmark/src/sig_checks.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';

/// Checks every library the JSON-lines run times on this machine before
/// anything is timed; throws a [StateError] naming the first failure.
Future<void> selfCheck(CipherBird lib, void Function(String) log) async {
  await checkHashes(lib);
  await checkAeads(lib);
  await checkSignatures(lib);
  await checkArgon2(lib);
  log('self-checks passed: digests, MACs, AEADs, signatures, X25519, Argon2id');
}
