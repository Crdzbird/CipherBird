part of '../../cipher_bird.dart';

/// OPAQUE (draft-irtf-cfrg-opaque, OPAQUE-3DH) methods on CipherBird.
extension CipherBirdOpaque on CipherBird {
  /// Client registration step 1: blind the password; returns {blind, request}.
  OprfBlindResult opaqueRegistrationRequest(Uint8List password) =>
      _withNativeBytes(
        password,
        (p, n) => _oprfBlindOut(
          (out) => _bind(
            'cipherbird_opaque_registration_request',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdOprfBlind>,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdOprfBlind>,
                  )
                >(s),
          )(p, n, out),
        ),
      );

  /// Server registration step; returns 64-byte registration response.
  Uint8List opaqueRegistrationResponse(
    Uint8List request,
    Uint8List serverPublicKey,
    Uint8List credentialIdentifier,
    Uint8List oprfSeed,
  ) => _withNativeAll(
    [request, serverPublicKey, credentialIdentifier, oprfSeed],
    (p) => _buf(
      (out) =>
          _bind(
            'cipherbird_opaque_registration_response',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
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
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(
            p[0],
            request.length,
            p[1],
            serverPublicKey.length,
            p[2],
            credentialIdentifier.length,
            p[3],
            oprfSeed.length,
            out,
          ),
    ),
  );
}
