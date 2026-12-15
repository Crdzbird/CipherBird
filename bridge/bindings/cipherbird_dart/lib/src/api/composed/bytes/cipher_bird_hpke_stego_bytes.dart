part of '../../../cipher_bird.dart';

/// The HPKE stego seal on bytes: the carrier is held in memory.
extension CipherBirdHpkeStegoBytes on CipherBird {
  /// [hpkeStegoSeal] on bytes; returns the encapsulation and the carrier.
  ({Uint8List enc, Uint8List carrier}) hpkeStegoSealBytes({
    required Uint8List recipientPublic,
    required Uint8List plaintext,
    required Uint8List cover,
    required MediaFormat coverFormat,
    Uint8List? aad,
    Uint8List? info,
  }) {
    final a = aad ?? Uint8List(0);
    final i = info ?? Uint8List(0);
    final encOut = calloc<CipherBirdBuffer>();
    try {
      final carrier = _withNativeAll(
        [recipientPublic, plaintext, a, i, cover],
        (p) => _buf(
          (o) => _composedBytes.hpkeStegoSeal(
            p[0],
            recipientPublic.length,
            p[1],
            plaintext.length,
            p[2],
            a.length,
            p[3],
            i.length,
            p[4],
            cover.length,
            coverFormat.value,
            encOut,
            o,
          ),
        ),
      );
      return (enc: _copyBuf(encOut.ref), carrier: carrier);
    } finally {
      calloc.free(encOut);
    }
  }

  /// [hpkeStegoOpen] on bytes.
  Uint8List hpkeStegoOpenBytes({
    required Uint8List recipientSecret,
    required Uint8List enc,
    required Uint8List stego,
    required MediaFormat stegoFormat,
    Uint8List? aad,
    Uint8List? info,
  }) {
    final a = aad ?? Uint8List(0);
    final i = info ?? Uint8List(0);
    return _withNativeAll(
      [recipientSecret, enc, a, i, stego],
      (p) => _buf(
        (o) => _composedBytes.hpkeStegoOpen(
          p[0],
          recipientSecret.length,
          p[1],
          enc.length,
          p[2],
          a.length,
          p[3],
          i.length,
          p[4],
          stego.length,
          stegoFormat.value,
          o,
        ),
      ),
    );
  }
}
