import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/probe.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;

/// The Ed25519 probes: key generation, and signing and verifying 64 bytes.
Future<List<Probe>> edProbes(CipherBird lib) async {
  final m = freshBytes(64);
  final ed = cg.Ed25519();
  final pair = await ed.newKeyPair();
  final cgSig = await ed.sign(m, keyPair: pair);
  final keys = lib.ed25519Keygen();
  final sig = lib.ed25519Sign(m, keys.secretKey);
  return [
    syncProbe('cipherbird', 'ed25519-keygen', 0, lib.ed25519Keygen),
    asyncProbe('cryptography', 'ed25519-keygen', 0, ed.newKeyPair),
    syncProbe(
      'cipherbird',
      'ed25519-sign',
      64,
      () => lib.ed25519Sign(m, keys.secretKey),
    ),
    asyncProbe(
      'cryptography',
      'ed25519-sign',
      64,
      () => ed.sign(m, keyPair: pair),
    ),
    syncProbe(
      'cipherbird',
      'ed25519-verify',
      64,
      () => lib.ed25519Verify(m, sig, keys.publicKey),
    ),
    asyncProbe(
      'cryptography',
      'ed25519-verify',
      64,
      () => ed.verify(m, signature: cgSig),
    ),
  ];
}
