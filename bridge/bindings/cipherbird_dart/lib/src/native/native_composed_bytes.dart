part of '../cipher_bird.dart';

/// The composed seals on bytes, looked up once.
final class _NativeComposedBytes {
  _NativeComposedBytes(DynamicLibrary lib)
    : physicalSeal = lib.lookupFunction<_Bytes4FormatC, _Bytes4FormatDart>(
        'cipherbird_physical_seal_bytes',
      ),
      physicalOpen = lib.lookupFunction<_Bytes3FormatC, _Bytes3FormatDart>(
        'cipherbird_physical_open_bytes',
      ),
      imageFactorSeal = lib.lookupFunction<_Bytes5FormatC, _Bytes5FormatDart>(
        'cipherbird_image_factor_seal_bytes',
      ),
      imageFactorOpen = lib.lookupFunction<_Bytes4FormatC, _Bytes4FormatDart>(
        'cipherbird_image_factor_open_bytes',
      ),
      hpkeStegoSeal = lib
          .lookupFunction<_Bytes5FormatOutC, _Bytes5FormatOutDart>(
            'cipherbird_hpke_stego_seal_bytes',
          ),
      hpkeStegoOpen = lib.lookupFunction<_Bytes5FormatC, _Bytes5FormatDart>(
        'cipherbird_hpke_stego_open_bytes',
      );

  final _Bytes4FormatDart physicalSeal;
  final _Bytes3FormatDart physicalOpen;
  final _Bytes5FormatDart imageFactorSeal;
  final _Bytes4FormatDart imageFactorOpen;
  final _Bytes5FormatOutDart hpkeStegoSeal;
  final _Bytes5FormatDart hpkeStegoOpen;
}
