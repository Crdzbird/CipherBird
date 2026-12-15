part of '../../../cipher_bird.dart';

/// OPRF blinding with a chosen scalar, for reproducing test vectors.
extension CipherBirdOprfBlindWithScalar on CipherBird {
  /// Deterministic blind with a caller-supplied scalar (test vectors).
  OprfBlindResult oprfBlindWithScalar(Uint8List input, Uint8List blind) =>
      _withNativeAll(
        [input, blind],
        (p) => _oprfBlindOut(
          (out) => _bind(
            'cipherbird_oprf_blind_with_scalar',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdOprfBlind>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdOprfBlind>,
                  )
                >(s),
          )(p[0], input.length, p[1], blind.length, out),
        ),
      );
}
