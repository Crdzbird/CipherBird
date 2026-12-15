import 'package:cipherbird_benchmark/src/ensure.dart';
import 'package:cipherbird_benchmark/src/inputs.dart';
import 'package:cipherbird_benchmark/src/pc_helpers.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;

/// Checks that every timed AEAD decrypts its own output, and that the
/// ChaCha20-Poly1305 and AES-256-GCM of PointyCastle and `cryptography`
/// agree byte for byte (the open probe feeds one's output to the other).
Future<void> checkAeads(CipherBird lib) async {
  final m = freshBytes(1000);
  final key = freshBytes(32);
  final n12 = freshBytes(12);
  final n24 = freshBytes(24);
  ensureSame(
    lib.xchacha20Decrypt(lib.xchacha20Encrypt(m, key), key),
    m,
    'cipherbird xchacha20poly1305',
  );
  ensureSame(
    lib.aes256gcmDecrypt(lib.aes256gcmEncrypt(m, key), key),
    m,
    'cipherbird aes256gcm',
  );
  final pcChachaCt = pcFinish(pcChacha(key, n12, encrypt: true), m);
  ensureSame(
    pcFinish(pcChacha(key, n12, encrypt: false), pcChachaCt),
    m,
    'pointycastle chacha20poly1305-ietf',
  );
  final pcGcmCt = pcGcm(key, n12, encrypt: true).process(m);
  ensureSame(
    pcGcm(key, n12, encrypt: false).process(pcGcmCt),
    m,
    'pointycastle aes256gcm',
  );
  final cgKey = cg.SecretKey(key);
  final agree = {'chacha20poly1305-ietf': pcChachaCt, 'aes256gcm': pcGcmCt};
  final ciphers = {
    'chacha20poly1305-ietf': (cg.Chacha20.poly1305Aead(), n12),
    'xchacha20poly1305': (cg.Xchacha20.poly1305Aead(), n24),
    'aes256gcm': (cg.AesGcm.with256bits(), n12),
  };
  for (final MapEntry(key: name, value: (cipher, nonce)) in ciphers.entries) {
    final box = await cipher.encrypt(m, secretKey: cgKey, nonce: nonce);
    final opened = await cipher.decrypt(box, secretKey: cgKey);
    ensureSame(opened, m, 'cryptography $name');
    if (agree[name] case final pcCt?) {
      ensureSame(box.concatenation(nonce: false), pcCt, '$name agree');
    }
  }
}
