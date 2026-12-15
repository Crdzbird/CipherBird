part of '../cipher_bird.dart';

/// BBS (draft-irtf-cfrg-bbs-signatures, BLS12-381-SHA-256) methods on CipherBird.
extension CipherBirdBbs on CipherBird {
  /// KeyGen from key material (>= 32 B) + optional key info. Throws on failure.
  KeyPairResult bbsKeygen(Uint8List keyMaterial, {Uint8List? keyInfo}) =>
      _withNativeAll(
        [keyMaterial, keyInfo ?? Uint8List(0)],
        (p) => _keyPair(
          (out) => _bind(
            'cipherbird_bbs_keygen',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdKeyPair>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdKeyPair>,
                  )
                >(s),
          )(p[0], keyMaterial.length, p[1], keyInfo?.length ?? 0, out),
        ),
      );

  /// Derive the 96-byte public key from a 32-byte secret key.
  Uint8List bbsSkToPk(Uint8List secretKey) => _withNativeBytes(
    secretKey,
    (p, n) => _buf(
      (out) => _bind(
        'cipherbird_bbs_sk_to_pk',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<Uint8>, Size, Pointer<CipherBirdBuffer>),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdBuffer>)
            >(s),
      )(p, n, out),
    ),
  );
}
