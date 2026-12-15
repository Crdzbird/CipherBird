/// The record names of the comparison table's columns, in column order.
const List<String> tableLibs = [
  'cipherbird',
  'pointycastle',
  'cryptography',
  'crypto',
];

const _mib = 1048576;

/// The bench/README.md operation and size each column of a table row
/// measures, by row name, null where the cell does not match exactly. Rows
/// left out (other sizes, other parameters, combined operations) have no
/// README counterpart and are not written to the JSON lines.
const Map<String, List<(String, int)?>> tableOps = {
  'SHA-256, 1 MiB': [
    ('sha256', _mib),
    ('sha256', _mib),
    ('sha256', _mib),
    ('sha256', _mib),
  ],
  'BLAKE3, 1 MiB': [('blake3-256', _mib), null, null, null],
  'XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB': [
    ('xchacha20poly1305', _mib),
    ('chacha20poly1305-ietf', _mib),
    ('chacha20poly1305-ietf', _mib),
    null,
  ],
  'AES-256-GCM encrypt, 1 MiB': [
    ('aes256gcm', _mib),
    ('aes256gcm', _mib),
    ('aes256gcm', _mib),
    null,
  ],
  'X25519 shared secret': [('x25519', 0), null, ('x25519', 0), null],
};
