import 'dart:typed_data';

import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart' as cg;
import 'package:pointycastle/export.dart' as pc;

const _abc = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const _blake3Empty =
    'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262';

/// Checks every timed digest and MAC: SHA-256 of "abc" and BLAKE3 of ""
/// against their published values, and SHA-512, BLAKE2b-256 and
/// HMAC-SHA-256 of a random message against CipherBird's output.
Future<void> checkHashes(CipherBird lib) async {
  final abc = Uint8List.fromList('abc'.codeUnits);
  ensureHex(lib.sha256(abc), _abc, 'cipherbird sha256');
  ensureHex(pc.SHA256Digest().process(abc), _abc, 'pointycastle sha256');
  ensureHex((await cg.Sha256().hash(abc)).bytes, _abc, 'cryptography sha256');
  ensureHex(crypto.sha256.convert(abc).bytes, _abc, 'crypto sha256');
  ensureHex(lib.blake3(Uint8List(0)), _blake3Empty, 'cipherbird blake3');
  final m = freshBytes(1000);
  final key = freshBytes(32);
  final sha512 = hex(lib.sha512(m));
  ensureHex(pc.SHA512Digest().process(m), sha512, 'pointycastle sha512');
  ensureHex((await cg.Sha512().hash(m)).bytes, sha512, 'cryptography sha512');
  ensureHex(crypto.sha512.convert(m).bytes, sha512, 'crypto sha512');
  final b2 = hex(lib.blake2bKeyed(m));
  ensureHex(
    pc.Blake2bDigest(digestSize: 32).process(m),
    b2,
    'pointycastle blake2b-256',
  );
  ensureHex(
    (await cg.Blake2b(hashLengthInBytes: 32).hash(m)).bytes,
    b2,
    'cryptography blake2b-256',
  );
  final mac = hex(lib.hmacSha256(m, key));
  ensureHex(
    (pc.HMac(pc.SHA256Digest(), 64)..init(pc.KeyParameter(key))).process(m),
    mac,
    'pointycastle hmac-sha256',
  );
  final cgMac = await cg.Hmac.sha256().calculateMac(
    m,
    secretKey: cg.SecretKey(key),
  );
  ensureHex(cgMac.bytes, mac, 'cryptography hmac-sha256');
  ensureHex(
    crypto.Hmac(crypto.sha256, key).convert(m).bytes,
    mac,
    'crypto hmac-sha256',
  );
}
