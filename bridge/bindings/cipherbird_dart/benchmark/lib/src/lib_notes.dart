const Map<String, String> _base = {
  'pointycastle': 'pure Dart',
  'cryptography': 'pure Dart (DartCryptography), Future API awaited per call',
  'crypto': 'pure Dart',
};

const _randomNonce =
    'binding draws a random nonce per call and returns '
    'nonce||ciphertext||tag; the others take a fixed nonce';

const Map<String, String> _byOp = {
  'cipherbird xchacha20poly1305': _randomNonce,
  'cipherbird aes256gcm': '$_randomNonce; hardware AES',
  'cipherbird aes256gcm-open': 'input is nonce||ciphertext||tag; hardware AES',
  'cipherbird p256-sign': 'RFC 6979 nonces, raw r||s',
  'cipherbird secp256k1-sign':
      'RFC 6979 nonces, low-S, 65-byte signature with recovery id',
  'pointycastle p256-sign': 'RFC 6979 nonces (DET-ECDSA), BigInt arithmetic',
  'pointycastle p256-verify': 'BigInt arithmetic',
  'pointycastle secp256k1-sign':
      'RFC 6979 nonces (DET-ECDSA), no low-S and no recovery id',
  'pointycastle aes256gcm': 'AESEngine in GCMBlockCipher, new cipher per call',
  'cryptography flow-merkle-tree': 'DartSha256.hashSync, no Future per call',
  'pointycastle aes256gcm-open':
      'AESEngine in GCMBlockCipher, new cipher per call',
};

/// The notes of [lib]'s record for [op]. [engine] is the native engine's
/// version; [fromTable] marks a cell timed as an awaited closure in the
/// comparison table.
String notesFor(
  String lib,
  String op, {
  required String engine,
  required bool fromTable,
}) => [
  if (lib == 'cipherbird')
    'cipherbird_dart over dart:ffi, native engine $engine',
  ?_base[lib],
  if (_byOp['$lib $op'] case final note?) '$op: $note',
  if (fromTable) '$op: timed as an awaited closure in the comparison table',
].join('; ');
