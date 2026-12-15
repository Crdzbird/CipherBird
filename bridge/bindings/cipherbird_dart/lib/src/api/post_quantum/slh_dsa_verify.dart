part of '../../cipher_bird.dart';

/// SLH-DSA (FIPS 205) signature verification.
extension CipherBirdSlhDsaVerify on CipherBird {
  /// Whether [sig] over [msg] holds under [publicKey] for [level] and [hash];
  /// false for a bad signature or a key or signature of the wrong size.
  bool slhDsaVerify(
    Uint8List msg,
    Uint8List sig,
    Uint8List publicKey,
    SlhDsaLevel level,
    SlhDsaHash hash,
  ) => _withNativeAll(
    [msg, sig, publicKey],
    (p) => _verified(
      _bind(
        'cipherbird_slh_dsa_verify',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Int32,
                Int32,
              ),
              int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                int,
                int,
              )
            >(s),
      )(
        p[0],
        msg.length,
        p[1],
        sig.length,
        p[2],
        publicKey.length,
        level.value,
        hash.value,
      ),
    ),
  );
}
