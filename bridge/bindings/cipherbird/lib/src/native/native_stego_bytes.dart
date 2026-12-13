part of '../cipher_bird.dart';

/// The byte steganography entry points, looked up once.
final class _NativeStegoBytes {
  _NativeStegoBytes(DynamicLibrary lib)
    : embed = lib.lookupFunction<_StegoBytesEmbedC, _StegoBytesEmbedDart>(
        'cipherbird_stego_embed_bytes',
      ),
      extract = lib.lookupFunction<_StegoBytesExtractC, _StegoBytesExtractDart>(
        'cipherbird_stego_extract_bytes',
      ),
      capacity = lib
          .lookupFunction<_StegoBytesCapacityC, _StegoBytesCapacityDart>(
            'cipherbird_stego_capacity_bytes',
          ),
      embedKeyed = lib.lookupFunction<_StegoBytesSealC, _StegoBytesSealDart>(
        'cipherbird_stego_embed_keyed_bytes',
      ),
      extractKeyed = lib
          .lookupFunction<_StegoBytesEmbedC, _StegoBytesEmbedDart>(
            'cipherbird_stego_extract_keyed_bytes',
          ),
      embedEncrypted = lib
          .lookupFunction<_StegoBytesSealC, _StegoBytesSealDart>(
            'cipherbird_stego_embed_encrypted_bytes',
          ),
      extractDecrypt = lib
          .lookupFunction<_StegoBytesEmbedC, _StegoBytesEmbedDart>(
            'cipherbird_stego_extract_decrypt_bytes',
          ),
      inspect = lib.lookupFunction<_StegoBytesInspectC, _StegoBytesInspectDart>(
        'cipherbird_stego_inspect_bytes',
      ),
      contentDigest = lib
          .lookupFunction<_StegoBytesDigestC, _StegoBytesDigestDart>(
            'cipherbird_stego_content_digest_bytes',
          ),
      detectHidden = lib
          .lookupFunction<_StegoBytesHiddenC, _StegoBytesHiddenDart>(
            'cipherbird_stego_detect_hidden_bytes',
          );

  final _StegoBytesEmbedDart embed;
  final _StegoBytesExtractDart extract;
  final _StegoBytesCapacityDart capacity;
  final _StegoBytesSealDart embedKeyed;
  final _StegoBytesEmbedDart extractKeyed;
  final _StegoBytesSealDart embedEncrypted;
  final _StegoBytesEmbedDart extractDecrypt;
  final _StegoBytesInspectDart inspect;
  final _StegoBytesDigestDart contentDigest;
  final _StegoBytesHiddenDart detectHidden;
}
