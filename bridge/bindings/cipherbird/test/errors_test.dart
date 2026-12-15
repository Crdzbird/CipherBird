import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;
  final message = Uint8List.fromList(utf8.encode('engine status test'));
  Matcher failsWith(int status, String name) => throwsA(
    isA<CipherBirdException>()
        .having((e) => e.status, 'status', status)
        .having((e) => e.statusName, 'statusName', name)
        .having((e) => e.message, 'message', isNotEmpty),
  );

  test('the engine speaks ABI major version 4', () {
    expect(lib.abiVersion() >> 16, 4);
    expect(lib.version(), startsWith('4.'));
  });

  test('a corrupted Ed25519 signature verifies as false', () {
    final kp = lib.ed25519Keygen();
    final sig = lib.ed25519Sign(message, kp.secretKey);
    expect(lib.ed25519Verify(message, sig, kp.publicKey), isTrue);
    final bad = Uint8List.fromList(sig)..[0] ^= 0x01;
    expect(lib.ed25519Verify(message, bad, kp.publicKey), isFalse);
  });

  test('a key of the wrong length raises CIPHERBIRD_E_ARGUMENT', () {
    expect(
      () => lib.xchacha20Encrypt(message, Uint8List(31)),
      failsWith(CipherBirdStatus.argument, 'CIPHERBIRD_E_ARGUMENT'),
    );
  });

  test('a tampered AEAD ciphertext raises CIPHERBIRD_E_VERIFY', () {
    final key = lib.symKeygen();
    final sealed = lib.xchacha20Encrypt(message, key);
    expect(lib.xchacha20Decrypt(sealed, key), message);
    final tampered = Uint8List.fromList(sealed)..[sealed.length - 1] ^= 0x80;
    expect(
      () => lib.xchacha20Decrypt(tampered, key),
      failsWith(CipherBirdStatus.verify, 'CIPHERBIRD_E_VERIFY'),
    );
  });

  test('an unknown token format carries CIPHERBIRD_E_ARGUMENT', () {
    expect(
      () => lib.tokenIssue('v9.local', Uint8List(32), message),
      throwsA(
        isA<TokenException>()
            .having((e) => e.status, 'status', TokenStatus.format)
            .having(
              (e) => e.cause?.status,
              'cause.status',
              CipherBirdStatus.argument,
            ),
      ),
    );
  });

  test('the exception names its status and is an Exception', () {
    const e = CipherBirdException(
      CipherBirdStatus.verify,
      'CIPHERBIRD_E_VERIFY',
      'tag mismatch',
    );
    expect(e, isA<Exception>());
    expect(
      e.toString(),
      'CipherBirdException(CIPHERBIRD_E_VERIFY): tag mismatch',
    );
    expect(
      CipherBirdStatus.nameOf(CipherBirdStatus.limit),
      'CIPHERBIRD_E_LIMIT',
    );
    expect(CipherBirdStatus.nameOf(99), 'CIPHERBIRD_E_UNKNOWN');
  });
}
