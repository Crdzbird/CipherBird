part of '../cipher_bird.dart';

/// ECVRF (RFC 9381) methods on CipherBird.
extension CipherBirdEcvrf on CipherBird {
  /// ECVRF key pair (pk 32 B, sk = 32-byte seed).
  KeyPairResult ecvrfKeygen() => _keyPair(
    (out) => _bind(
      'cipherbird_ecvrf_keygen',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<CipherBirdKeyPair>),
            int Function(Pointer<CipherBirdKeyPair>)
          >(s),
    )(out),
  );

  /// Derive the public key Y = x,B from a 32-byte secret seed.
  Uint8List ecvrfPublicKey(Uint8List secretKey) =>
      _ecvrfOneIn('cipherbird_ecvrf_public_key', secretKey);

  /// Prove: returns the 80-byte proof for (sk, alpha).
  Uint8List ecvrfProve(Uint8List secretKey, Uint8List alpha) => _withNativeAll(
    [secretKey, alpha],
    (p) => _buf(
      (out) => _bind(
        'cipherbird_ecvrf_prove',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(p[0], secretKey.length, p[1], alpha.length, out),
    ),
  );

  /// proof_to_hash: returns the 64-byte VRF output beta for a proof.
  Uint8List ecvrfProofToHash(Uint8List proof) =>
      _ecvrfOneIn('cipherbird_ecvrf_proof_to_hash', proof);

  Uint8List _ecvrfOneIn(String symbol, Uint8List data) => _withNativeBytes(
    data,
    (p, n) => _buf(
      (out) => _bind(
        symbol,
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdBuffer>),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdBuffer>)
            >(s),
      )(p, n, out),
    ),
  );
}
