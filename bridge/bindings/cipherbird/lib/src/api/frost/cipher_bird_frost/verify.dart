part of '../../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrostVerify on CipherBird {
  /// Verify an aggregate signature with standard Ed25519.
  bool frostVerify(Uint8List msg, Uint8List sig, Uint8List groupPublicKey) =>
      _withNativeAll(
        [msg, sig, groupPublicKey],
        (p) => _verified(
          _bind(
            'cipherbird_frost_verify',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Uint8>,
                    Size,
                  ),
                  int Function(
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                    Pointer<Uint8>,
                    int,
                  )
                >(s),
          )(p[0], msg.length, p[1], sig.length, p[2], groupPublicKey.length),
        ),
      );
}
