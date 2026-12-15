part of '../../cipher_bird.dart';

typedef _SymKeygenC = Int32 Function(Pointer<CipherBirdBuffer> out);
typedef _SymKeygenDart = int Function(Pointer<CipherBirdBuffer> out);
typedef _XChaCha20EncC =
    Int32 Function(
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _XChaCha20EncDart =
    int Function(
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _XChaCha20DecC =
    Int32 Function(
      Pointer<Uint8> ciphertext,
      Size ctLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _XChaCha20DecDart =
    int Function(
      Pointer<Uint8> ciphertext,
      int ctLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Aes256GcmEncC =
    Int32 Function(
      Pointer<Uint8> plaintext,
      Size ptLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Aes256GcmEncDart =
    int Function(
      Pointer<Uint8> plaintext,
      int ptLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Aes256GcmDecC =
    Int32 Function(
      Pointer<Uint8> ciphertext,
      Size ctLen,
      Pointer<Uint8> key,
      Size keyLen,
      Pointer<Uint8> aad,
      Size aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Aes256GcmDecDart =
    int Function(
      Pointer<Uint8> ciphertext,
      int ctLen,
      Pointer<Uint8> key,
      int keyLen,
      Pointer<Uint8> aad,
      int aadLen,
      Pointer<CipherBirdBuffer> out,
    );
typedef _Aes256GcmAvailableC = Int32 Function();
typedef _Aes256GcmAvailableDart = int Function();
