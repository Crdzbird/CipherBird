part of '../../../cipher_bird.dart';

typedef _OpaqueServerFinishNative =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<CipherBirdBuffer>,
    );

typedef _OpaqueServerFinishCall =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<CipherBirdBuffer>,
    );

/// The five-input shape of finalize_request and client_finish, before the
/// struct out-parameter [T].
typedef _OpaqueFiveInNative<T extends NativeType> =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<T>,
    );

typedef _OpaqueFiveInCall<T extends NativeType> =
    int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<T>,
    );
