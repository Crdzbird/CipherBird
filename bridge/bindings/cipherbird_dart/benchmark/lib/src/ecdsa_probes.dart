import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_benchmark/src/probe.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:pointycastle/export.dart' as pc;

/// The ECDSA probes: P-256 over a 64-byte message and secp256k1 over a
/// 32-byte digest.
List<Probe> ecdsaProbes(CipherBird lib) {
  final m = freshBytes(64);
  final digest = freshBytes(32);
  final p = lib.p256GenerateKey();
  final pSig = lib.p256Sign(p.secretKey, m);
  final k = lib.secp256k1Keygen();
  final (pPriv, pPub) = pcKeyPair('secp256r1', freshBytes(32));
  final signer = pcEcdsa(pc.SHA256Digest())
    ..init(true, pc.PrivateKeyParameter<pc.ECPrivateKey>(pPriv));
  final verifier = pcEcdsa(pc.SHA256Digest())
    ..init(false, pc.PublicKeyParameter<pc.ECPublicKey>(pPub));
  final pcSig = signer.generateSignature(m) as pc.ECSignature;
  final (kPriv, _) = pcKeyPair('secp256k1', freshBytes(32));
  final kSigner = pcEcdsa(null)
    ..init(true, pc.PrivateKeyParameter<pc.ECPrivateKey>(kPriv));
  return [
    syncProbe(
      'cipherbird',
      'p256-sign',
      64,
      () => lib.p256Sign(p.secretKey, m),
    ),
    syncProbe(
      'pointycastle',
      'p256-sign',
      64,
      () => signer.generateSignature(m),
    ),
    syncProbe(
      'cipherbird',
      'p256-verify',
      64,
      () => lib.p256Verify(p.publicKey, m, pSig),
    ),
    syncProbe(
      'pointycastle',
      'p256-verify',
      64,
      () => verifier.verifySignature(m, pcSig),
    ),
    syncProbe(
      'cipherbird',
      'secp256k1-sign',
      32,
      () => lib.secp256k1Sign(digest, k.secretKey),
    ),
    syncProbe(
      'pointycastle',
      'secp256k1-sign',
      32,
      () => kSigner.generateSignature(digest),
    ),
  ];
}
