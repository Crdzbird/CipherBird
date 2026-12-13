part of '../../cipher_bird.dart';

/// Encrypted steganography on bytes and the file key, off the calling thread.
extension CipherBirdAsyncMediaKeyed on CipherBird {
  /// [stegoEmbedEncryptedBytes] on [runner].
  Future<Uint8List> stegoEmbedEncryptedBytesAsync(
    Uint8List cover,
    MediaFormat format,
    Uint8List plaintext,
    Uint8List masterKey, {
    CipherBirdRunner runner = const CipherBirdIsolateRunner(),
  }) => runner.run(
    EngineCallJob(
      symbol: 'cipherbird_stego_embed_encrypted_bytes',
      args: [
        JobArg.bytes(cover),
        JobArg.i32(format.value),
        JobArg.bytes(plaintext),
        JobArg.bytes(masterKey),
      ],
      returns: JobReturn.buffer,
      cost: cover.length,
      inline: () => CipherBird.instance.stegoEmbedEncryptedBytes(
        cover,
        format,
        plaintext,
        masterKey,
      ),
      decodeReply: (r) => r.bytes,
    ),
  );

  /// [stegoExtractDecryptBytes] on [runner].
  Future<Uint8List> stegoExtractDecryptBytesAsync(
    Uint8List stego,
    MediaFormat format,
    Uint8List masterKey, {
    CipherBirdRunner runner = const CipherBirdIsolateRunner(),
  }) => runner.run(
    EngineCallJob(
      symbol: 'cipherbird_stego_extract_decrypt_bytes',
      args: [
        JobArg.bytes(stego),
        JobArg.i32(format.value),
        JobArg.bytes(masterKey),
      ],
      returns: JobReturn.buffer,
      cost: stego.length,
      inline: () => CipherBird.instance.stegoExtractDecryptBytes(
        stego,
        format,
        masterKey,
      ),
      decodeReply: (r) => r.bytes,
    ),
  );

  /// [keyFromBytes] on [runner].
  Future<Uint8List> keyFromBytesAsync(
    Uint8List bytes, {
    CipherBirdRunner runner = const CipherBirdIsolateRunner(),
  }) => runner.run(
    EngineCallJob(
      symbol: 'cipherbird_key_from_file',
      args: [JobArg.file('bin', bytes)],
      returns: JobReturn.buffer,
      cost: bytes.length,
      inline: () => CipherBird.instance.keyFromBytes(bytes),
      decodeReply: (r) => r.bytes,
    ),
  );
}
