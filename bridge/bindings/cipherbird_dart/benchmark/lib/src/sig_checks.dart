import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;
import 'package:pointycastle/export.dart' as pc;

/// Checks that every timed signature verifies, that Ed25519, P-256 and
/// secp256k1 (after low-S) signatures of one key and message agree across
/// libraries (all are deterministic), that the secp256k1 recovery id
/// recovers the key, and that X25519 agrees in both directions.
Future<void> checkSignatures(CipherBird lib) async {
  final m = freshBytes(64);
  final ed = lib.ed25519Keygen();
  final edSig = lib.ed25519Sign(m, ed.secretKey);
  ensure(lib.ed25519Verify(m, edSig, ed.publicKey), 'cipherbird ed25519');
  final cgEd = cg.Ed25519();
  final cgPair = await cgEd.newKeyPairFromSeed(ed.secretKey.sublist(0, 32));
  final cgSig = await cgEd.sign(m, keyPair: cgPair);
  ensure(await cgEd.verify(m, signature: cgSig), 'cryptography ed25519');
  ensureSame(cgSig.bytes, edSig, 'ed25519 agree');
  final p = lib.p256GenerateKey();
  final pSig = lib.p256Sign(p.secretKey, m);
  ensure(lib.p256Verify(p.publicKey, m, pSig), 'cipherbird p256');
  final (pPriv, pPub) = pcKeyPair('secp256r1', p.secretKey);
  final pcSig = _pcSign(pc.SHA256Digest(), pPriv, m);
  ensure(_pcVerify(pc.SHA256Digest(), pPub, m, pcSig), 'pointycastle p256');
  ensureSame(_rs(pcSig), pSig, 'p256 agree');
  final digest = freshBytes(32);
  final k = lib.secp256k1Keygen();
  final kSig = lib.secp256k1Sign(digest, k.secretKey);
  final kRs = kSig.sublist(0, 64);
  ensure(lib.secp256k1Verify(digest, kRs, k.publicKey), 'cipherbird k1');
  ensureSame(lib.secp256k1Recover(digest, kSig), k.publicKey, 'k1 recover');
  final (kPriv, kPub) = pcKeyPair('secp256k1', k.secretKey);
  final kPcSig = _pcSign(null, kPriv, digest);
  ensure(_pcVerify(null, kPub, digest, kPcSig), 'pointycastle secp256k1');
  ensureSame(_rs(kPcSig.normalize(kPriv.parameters!)), kRs, 'k1 agree');
  final a = lib.x25519Keygen();
  final b = lib.x25519Keygen();
  final ab = lib.x25519SharedSecret(a.secretKey, b.publicKey);
  ensureSame(ab, lib.x25519SharedSecret(b.secretKey, a.publicKey), 'x25519');
  final cgX = cg.X25519();
  final cgA = await cgX.newKeyPairFromSeed(a.secretKey);
  final cgB = await (await cgX.newKeyPairFromSeed(
    b.secretKey,
  )).extractPublicKey();
  final cgAb = await cgX.sharedSecretKey(keyPair: cgA, remotePublicKey: cgB);
  ensureSame(await cgAb.extractBytes(), ab, 'x25519 agree');
}

pc.ECSignature _pcSign(pc.Digest? d, pc.ECPrivateKey key, Uint8List m) =>
    (pcEcdsa(d)..init(true, pc.PrivateKeyParameter<pc.ECPrivateKey>(key)))
            .generateSignature(m)
        as pc.ECSignature;

bool _pcVerify(
  pc.Digest? d,
  pc.ECPublicKey key,
  Uint8List m,
  pc.ECSignature s,
) => (pcEcdsa(d)..init(false, pc.PublicKeyParameter<pc.ECPublicKey>(key)))
    .verifySignature(m, s);

List<int> _rs(pc.ECSignature s) => [
  for (final v in [s.r, s.s]) ...hexBytes(v.toRadixString(16).padLeft(64, '0')),
];
