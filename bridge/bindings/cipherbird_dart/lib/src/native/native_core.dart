part of '../cipher_bird.dart';

final class _NativeCore {
  _NativeCore(DynamicLibrary lib)
    : init = lib.lookupFunction<_InitC, _InitDart>('cipherbird_init'),
      version = lib.lookupFunction<_VersionC, _VersionDart>(
        'cipherbird_version',
      ),
      lastError = lib.lookupFunction<_LastErrorC, _LastErrorDart>(
        'cipherbird_last_error',
      ),
      statusName = lib.lookupFunction<_StatusNameC, _StatusNameDart>(
        'cipherbird_status_name',
      ),
      randomBytes = lib.lookupFunction<_RandomBytesC, _RandomBytesDart>(
        'cipherbird_random_bytes',
      ),
      trueRandomBytes = lib.lookupFunction<_RandomBytesC, _RandomBytesDart>(
        'cipherbird_true_random_bytes',
      ),
      trueRandomAvailable = lib
          .lookupFunction<_TrueRandomAvailableC, _TrueRandomAvailableDart>(
            'cipherbird_true_random_available',
          ),
      secureEqual = lib.lookupFunction<_SecureEqualC, _SecureEqualDart>(
        'cipherbird_secure_equal',
      ),
      bufferFree = lib.lookupFunction<_BufferFreeC, _BufferFreeDart>(
        'cipherbird_buffer_free',
      );

  final _InitDart init;
  final _VersionDart version;
  final _LastErrorDart lastError;
  final _StatusNameDart statusName;
  final _RandomBytesDart randomBytes;
  final _RandomBytesDart trueRandomBytes;
  final _TrueRandomAvailableDart trueRandomAvailable;
  final _SecureEqualDart secureEqual;
  final _BufferFreeDart bufferFree;
}
