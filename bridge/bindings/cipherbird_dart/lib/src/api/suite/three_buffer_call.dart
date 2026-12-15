part of '../../cipher_bird.dart';

/// Suite - one-call advanced combinations.
///
/// A high-level facade that composes hybrid KEM, hybrid signatures,
/// MolecularVault, media entropy, keyring, Shamir and Keccak into single calls.
/// Every seal is authenticated and fails closed; the post-quantum envelopes are
/// self-describing (they carry the KEM ciphertext), so a recipient needs only
/// their long-term secret key. Requires the native library built with OpenSSL
/// and post-quantum support.
extension CipherBirdSuiteThreeBufferCall on CipherBird {
  Uint8List _suiteBuf3(
    String symbol,
    Uint8List a,
    Uint8List b,
    Uint8List c,
    Uint8List? aad,
  ) {
    final pa = _toNative(a), pb = _toNative(b), pc = _toNative(c);
    final pad = (aad != null && aad.isNotEmpty) ? _toNative(aad) : nullptr;
    try {
      return _buf(
        (o) => _bind(
          symbol,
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
        )(pa, a.length, pb, b.length, pc, c.length, pad, aad?.length ?? 0, o),
      );
    } finally {
      if (pa != nullptr) {
        calloc.free(pa);
      }
      if (pb != nullptr) {
        calloc.free(pb);
      }
      if (pc != nullptr) {
        calloc.free(pc);
      }
      if (pad != nullptr) {
        calloc.free(pad);
      }
    }
  }
}
