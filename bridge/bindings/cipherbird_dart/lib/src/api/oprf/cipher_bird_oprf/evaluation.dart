part of '../../../cipher_bird.dart';

/// OPRF (RFC 9497) methods on CipherBird.
extension CipherBirdOprfEvaluation on CipherBird {
  /// Server: evaluate a blinded element under the secret key.
  Uint8List oprfBlindEvaluate(Uint8List secretKey, Uint8List blindedElement) =>
      _withNativeAll(
        [secretKey, blindedElement],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_oprf_blind_evaluate',
            (l, s) => l.lookupFunction<_OprfTwoInNative, _OprfTwoInCall>(s),
          )(p[0], secretKey.length, p[1], blindedElement.length, out),
        ),
      );

  /// Client: unblind the evaluated element; returns 64-byte PRF output.
  Uint8List oprfFinalize(
    Uint8List input,
    Uint8List blind,
    Uint8List evaluatedElement,
  ) => _withNativeAll(
    [input, blind, evaluatedElement],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_oprf_finalize',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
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
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(
            p[0],
            input.length,
            p[1],
            blind.length,
            p[2],
            evaluatedElement.length,
            out,
          ),
    ),
  );
}
