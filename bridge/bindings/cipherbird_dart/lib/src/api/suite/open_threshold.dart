part of '../../cipher_bird.dart';

/// Suite - one-call advanced combinations.
///
/// A high-level facade that composes hybrid KEM, hybrid signatures,
/// MolecularVault, media entropy, keyring, Shamir and Keccak into single calls.
/// Every seal is authenticated and fails closed; the post-quantum envelopes are
/// self-describing (they carry the KEM ciphertext), so a recipient needs only
/// their long-term secret key. Requires the native library built with OpenSSL
/// and post-quantum support.
extension CipherBirdSuiteOpenThreshold on CipherBird {
  /// Reconstruct the master from any k of the shares and open the envelope.
  Uint8List suiteOpenThreshold(
    Uint8List envelope,
    List<Uint8List> shares, {
    Uint8List? aad,
  }) {
    final blob = BytesBuilder();
    shares.forEach(blob.add);
    final joined = blob.toBytes();
    final pe = _toNative(envelope);
    final ps = _toNative(joined);
    final pa = (aad != null && aad.isNotEmpty) ? _toNative(aad) : nullptr;
    try {
      return _buf(
        (o) => _bind(
          'cipherbird_suite_open_threshold',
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
        )(pe, envelope.length, ps, joined.length, pa, aad?.length ?? 0, o),
      );
    } finally {
      if (pe != nullptr) {
        calloc.free(pe);
      }
      if (ps != nullptr) {
        calloc.free(ps);
      }
      if (pa != nullptr) {
        calloc.free(pa);
      }
    }
  }
}
