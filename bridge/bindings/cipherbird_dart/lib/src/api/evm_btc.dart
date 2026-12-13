part of '../cipher_bird.dart';

/// EVM / Bitcoin interop: Keccak-256, RIPEMD-160 and secp256k1 ECDSA.
extension CipherBirdEvmBtc on CipherBird {
  /// Keccak-256 (ORIGINAL padding, Ethereum). 32-byte digest. NOT SHA3-256.
  /// Used for tx hashing, contract-address derivation, ABI selectors, EIP-55.
  Uint8List keccak256(Uint8List msg) {
    final pm = _toNative(msg);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_keccak256',
          (l, s) => l.lookupFunction<_Keccak256Native, _Keccak256Call>(s),
        )(pm, msg.length),
      );
    } finally {
      if (pm != nullptr) calloc.free(pm);
    }
  }

  /// RIPEMD-160. 20-byte digest. Bitcoin HASH160(x) = ripemd160(sha256(x)).
  Uint8List ripemd160(Uint8List msg) {
    final pm = _toNative(msg);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_ripemd160',
          (l, s) => l.lookupFunction<_Ripemd160Native, _Ripemd160Call>(s),
        )(pm, msg.length),
      );
    } finally {
      if (pm != nullptr) calloc.free(pm);
    }
  }

  /// secp256k1 keypair: secretKey(32) + publicKey(65 uncompressed, 0x04‖X‖Y).
  KeyPairResult secp256k1Keygen() => _extractKeyPair(
    _bind(
      'cipherbird_secp256k1_keygen',
      (l, s) =>
          l.lookupFunction<_Secp256k1KeygenNative, _Secp256k1KeygenCall>(s),
    )(),
  );

  /// Derive the public key from a 32-byte secret key.
  /// [compressed] true -> 33 bytes (0x02/0x03‖X), false -> 65 bytes (0x04‖X‖Y).
  Uint8List secp256k1Pubkey(Uint8List secretKey, {bool compressed = false}) {
    final sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_secp256k1_pubkey',
          (l, s) =>
              l.lookupFunction<_Secp256k1PubkeyNative, _Secp256k1PubkeyCall>(s),
        )(sp, secretKey.length, compressed ? 1 : 0),
      );
    } finally {
      if (sp != nullptr) calloc.free(sp);
    }
  }

  /// Sign a 32-byte [digest] (RFC6979 deterministic, low-S). Returns 65 bytes:
  /// r(32)‖s(32)‖recovery_id(1). The caller hashes first (Ethereum:
  /// keccak256(rlp(tx)); Bitcoin: sha256(sha256(preimage))).
  Uint8List secp256k1Sign(Uint8List digest, Uint8List secretKey) {
    if (digest.length != 32) {
      throw ArgumentError(
        'secp256k1 sign: digest must be 32 bytes, got ${digest.length}',
      );
    }
    final dp = _toNative(digest), sp = _toNative(secretKey);
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_secp256k1_sign',
          (l, s) =>
              l.lookupFunction<_Secp256k1SignNative, _Secp256k1SignCall>(s),
        )(dp, sp, secretKey.length),
      );
    } finally {
      if (dp != nullptr) calloc.free(dp);
      if (sp != nullptr) calloc.free(sp);
    }
  }
}
