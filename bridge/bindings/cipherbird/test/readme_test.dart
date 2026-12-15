import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

/// The README's quick start and recipes, line for line, so every snippet
/// there compiles and does what the text says.
Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;

  test('quick start', () {
    final key = SymmetricKey.generate();
    final box = key.encryptText('meet at dawn');
    expect(key.decryptText(box), 'meet at dawn');

    final signer = SigningKey.generate(algorithm: SignatureAlgorithm.hybrid);
    final signature = signer.signText('release 1.0.0');
    expect(signer.verifyKey.verifyText('release 1.0.0', signature), isTrue);

    final me = KemKeyPair.generate();
    final blob = KemKeyPair.encryptTextFor(me.publicKey, 'for your eyes only');
    expect(me.decryptText(blob), 'for your eyes only');
  });

  test('hash', () {
    final digest = lib.hash.sha256('hello'.bytes);
    final long = lib.hash.blake3('hello'.bytes, outLen: 64);
    expect(digest.hex, startsWith('2cf24dba'));
    expect(long.length, 64);
  });

  test('encrypt and decrypt', () {
    final key = lib.aead.symKeygen();
    final sealed = lib.aead.xchacha20Encrypt('secret'.bytes, key, 'v1'.bytes);
    final opened = lib.aead.xchacha20Decrypt(sealed, key, 'v1'.bytes);
    expect(opened.text, 'secret');
    key.wipe();
  });

  test('sign and verify', () {
    final pair = lib.asym.ed25519Keygen();
    final sig = lib.asym.ed25519Sign('message'.bytes, pair.secretKey);
    final ok = lib.asym.ed25519Verify('message'.bytes, sig, pair.publicKey);
    expect(ok, isTrue);
  });

  test('passwords', () {
    final phc = lib.easy.hashPassword('correct horse battery staple');
    final valid = lib.easy.verifyPassword('correct horse battery staple', phc);
    final salt = lib.easy.randomBytes(16);
    final key = lib.hash.argon2idDerive(
      'correct horse battery staple',
      salt,
      ops: 3,
      mem: 128 * 1024 * 1024,
    );
    expect(valid, isTrue);
    expect(key.length, 32);
  });

  test('key encapsulation', () {
    const level = MlKemLevel.level768;
    final bob = lib.pq.mlKem.keygen(level);
    final (ciphertext, secret) = lib.pq.mlKem.encapsulate(bob.publicKey, level);
    final same = lib.pq.mlKem.decapsulate(ciphertext, bob.secretKey, level);
    expect(same.constantTimeEquals(secret), isTrue);

    final hybrid = lib.pq.hybridKem.keygen();
    final (ct, shared) = lib.pq.hybridKem.encapsulate(hybrid.publicKey);
    expect(lib.pq.hybridKem.decapsulate(ct, hybrid.secretKey), shared);
  });

  test('errors', () {
    final key = lib.aead.symKeygen();
    final sealed = lib.aead.xchacha20Encrypt('secret'.bytes, key);
    sealed[sealed.length - 1] ^= 1;
    expect(
      () => lib.aead.xchacha20Decrypt(sealed, key),
      throwsA(
        isA<CipherBirdException>().having(
          (e) => e.status,
          'status',
          CipherBirdStatus.verify,
        ),
      ),
    );
  });
}
