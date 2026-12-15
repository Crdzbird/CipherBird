part of '../../../cipher_bird.dart';

/// The OPRF server's one-shot evaluation.
extension CipherBirdOprfEvaluate on CipherBird {
  /// Server one-shot: compute the PRF output directly from the key + input.
  Uint8List oprfEvaluate(Uint8List secretKey, Uint8List input) =>
      _withNativeAll(
        [secretKey, input],
        (p) => _buf(
          (out) => _bind(
            'cipherbird_oprf_evaluate',
            (l, s) => l.lookupFunction<_OprfTwoInNative, _OprfTwoInCall>(s),
          )(p[0], secretKey.length, p[1], input.length, out),
        ),
      );
}

typedef _OprfTwoInNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _OprfTwoInCall =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );
