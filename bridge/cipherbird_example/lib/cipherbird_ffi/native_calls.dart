part of '../cipherbird_ffi.dart';

DynamicLibrary _openLib() {
  if (Platform.isIOS) {
    return DynamicLibrary.process();
  }
  if (Platform.isAndroid || Platform.isLinux) {
    return DynamicLibrary.open('libcipherbird_c.so');
  }
  if (Platform.isMacOS) {
    return DynamicLibrary.open('libcipherbird_c.dylib');
  }
  throw UnsupportedError('Unsupported platform: ${Platform.operatingSystem}');
}

final DynamicLibrary _dylib = _openLib();

typedef _Out = Pointer<CryptoBuffer>;
typedef _Blake2bC =
    Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size, _Out);
typedef _Blake2bDart =
    int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, _Out);
typedef _SymKeygenC = Int32 Function(_Out);
typedef _SymKeygenDart = int Function(_Out);
typedef _AeadC =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      _Out,
    );
typedef _AeadDart =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      _Out,
    );
typedef _SpanPairC = Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _SpanPairDart = int Function(Pointer<Uint8>, int, Pointer<Uint8>, int);

final _init = _dylib.lookupFunction<Int32 Function(), int Function()>(
  'cipherbird_init',
);
final _version = _dylib
    .lookupFunction<Pointer<Utf8> Function(), Pointer<Utf8> Function()>(
      'cipherbird_version',
    );
final _lastError = _dylib
    .lookupFunction<Pointer<Utf8> Function(), Pointer<Utf8> Function()>(
      'cipherbird_last_error',
    );
final _statusName = _dylib
    .lookupFunction<Pointer<Utf8> Function(Int32), Pointer<Utf8> Function(int)>(
      'cipherbird_status_name',
    );
final _blake2b = _dylib.lookupFunction<_Blake2bC, _Blake2bDart>(
  'cipherbird_blake2b',
);
final _symKeygen = _dylib.lookupFunction<_SymKeygenC, _SymKeygenDart>(
  'cipherbird_sym_keygen',
);
final _xchaEncrypt = _dylib.lookupFunction<_AeadC, _AeadDart>(
  'cipherbird_xchacha20_encrypt',
);
final _xchaDecrypt = _dylib.lookupFunction<_AeadC, _AeadDart>(
  'cipherbird_xchacha20_decrypt',
);
final _bufFree = _dylib
    .lookupFunction<Void Function(_Out), void Function(_Out)>(
      'cipherbird_buffer_free',
    );
final _secEqual = _dylib.lookupFunction<_SpanPairC, _SpanPairDart>(
  'cipherbird_secure_equal',
);

const int _ok = 0;
const int _verifyFailed = 2;
