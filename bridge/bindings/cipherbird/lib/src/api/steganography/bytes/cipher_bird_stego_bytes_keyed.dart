part of '../../../cipher_bird.dart';

/// Keyed and encrypted steganography on bytes.
extension CipherBirdStegoBytesKeyed on CipherBird {
  /// [stegoEmbedKeyed] on bytes: placement permuted under [key].
  Uint8List stegoEmbedKeyedBytes(
    Uint8List cover,
    MediaFormat format,
    Uint8List payload,
    Uint8List key,
  ) => _sealBytes(_stegoBytes.embedKeyed, cover, format, payload, key);

  /// [stegoExtractKeyed] on bytes.
  Uint8List stegoExtractKeyedBytes(
    Uint8List stego,
    MediaFormat format,
    Uint8List key,
  ) => _openBytes(_stegoBytes.extractKeyed, stego, format, key);

  /// [stegoEmbedEncrypted] on bytes: sealed under [masterKey], then hidden.
  Uint8List stegoEmbedEncryptedBytes(
    Uint8List cover,
    MediaFormat format,
    Uint8List plaintext,
    Uint8List masterKey,
  ) => _sealBytes(
    _stegoBytes.embedEncrypted,
    cover,
    format,
    plaintext,
    masterKey,
  );

  /// [stegoExtractDecrypt] on bytes.
  Uint8List stegoExtractDecryptBytes(
    Uint8List stego,
    MediaFormat format,
    Uint8List masterKey,
  ) => _openBytes(_stegoBytes.extractDecrypt, stego, format, masterKey);

  Uint8List _sealBytes(
    _StegoBytesSealDart fn,
    Uint8List cover,
    MediaFormat format,
    Uint8List payload,
    Uint8List key,
  ) => _withNativeBytes(
    cover,
    (c, cn) => _withNativeBytes(
      payload,
      (p, pn) => _withNativeBytes(
        key,
        (k, kn) => _checkBufResult(fn(c, cn, format.value, p, pn, k, kn)),
      ),
    ),
  );

  Uint8List _openBytes(
    _StegoBytesEmbedDart fn,
    Uint8List stego,
    MediaFormat format,
    Uint8List key,
  ) => _withNativeBytes(
    stego,
    (s, sn) => _withNativeBytes(
      key,
      (k, kn) => _checkBufResult(fn(s, sn, format.value, k, kn)),
    ),
  );
}
