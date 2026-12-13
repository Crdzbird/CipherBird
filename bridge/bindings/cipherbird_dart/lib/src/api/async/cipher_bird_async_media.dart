part of '../../cipher_bird.dart';

/// Steganography on bytes, off the calling thread.
extension CipherBirdAsyncMedia on CipherBird {
  /// [stegoEmbedBytes] on [runner].
  Future<Uint8List> stegoEmbedBytesAsync(
    Uint8List cover,
    MediaFormat format,
    Uint8List payload, {
    CipherBirdRunner runner = const CipherBirdIsolateRunner(),
  }) => runner.run(
    EngineCallJob(
      symbol: 'cipherbird_stego_embed_bytes',
      args: [
        JobArg.bytes(cover),
        JobArg.i32(format.value),
        JobArg.bytes(payload),
      ],
      returns: JobReturn.buffer,
      cost: cover.length,
      inline: () => CipherBird.instance.stegoEmbedBytes(cover, format, payload),
      decodeReply: (r) => r.bytes,
    ),
  );

  /// [stegoExtractBytes] on [runner].
  Future<Uint8List> stegoExtractBytesAsync(
    Uint8List stego,
    MediaFormat format, {
    CipherBirdRunner runner = const CipherBirdIsolateRunner(),
  }) => runner.run(
    EngineCallJob(
      symbol: 'cipherbird_stego_extract_bytes',
      args: [JobArg.bytes(stego), JobArg.i32(format.value)],
      returns: JobReturn.buffer,
      cost: stego.length,
      inline: () => CipherBird.instance.stegoExtractBytes(stego, format),
      decodeReply: (r) => r.bytes,
    ),
  );
}
