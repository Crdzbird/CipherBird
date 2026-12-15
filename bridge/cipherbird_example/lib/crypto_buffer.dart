import 'dart:ffi';

/// The C `CryptoBuffer`: engine-owned bytes, released with
/// `cipherbird_buffer_free`.
final class CryptoBuffer extends Struct {
  external Pointer<Uint8> data;

  @Size()
  external int len;
}
