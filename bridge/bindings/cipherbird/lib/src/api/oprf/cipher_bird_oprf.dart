part of '../../cipher_bird.dart';

/// OPRF (RFC 9497) methods on CipherBird.
extension CipherBirdOprf on CipherBird {
  /// Derive an OPRF key pair from a seed (+ optional info). Throws on failure.
  KeyPairResult oprfDeriveKeyPair(Uint8List seed, {Uint8List? info}) =>
      _withNativeAll(
        [seed, info ?? Uint8List(0)],
        (p) => _keyPair(
          (out) => _bind(
            'cipherbird_oprf_derive_keypair',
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
          )(p[0], seed.length, p[1], info?.length ?? 0, out),
        ),
      );

  /// Client: blind an input with a fresh random scalar.
  OprfBlindResult oprfBlind(Uint8List input) => _withNativeBytes(
    input,
    (p, n) => _oprfBlindOut(
      (out) => _bind(
        'cipherbird_oprf_blind',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdOprfBlind>,
              ),
              int Function(Pointer<Uint8>, int, Pointer<CipherBirdOprfBlind>)
            >(s),
      )(p, n, out),
    ),
  );

  /// The blind a call writes to its `CryptoOprfBlind* out`, released with
  /// cipherbird_oprf_blind_free once copied.
  OprfBlindResult _oprfBlindOut(
    int Function(Pointer<CipherBirdOprfBlind> out) call,
  ) => _frostOwnedOut(
    'cipherbird_oprf_blind_free',
    calloc<CipherBirdOprfBlind>(),
    call,
    (o) => OprfBlindResult(
      _frostCopy(o.ref.blind),
      _frostCopy(o.ref.blindedElement),
    ),
  );
}
