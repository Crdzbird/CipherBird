import cipherbird

cipherbird.init()
print(cipherbird.version())

key = cipherbird.random_bytes(32)
box = cipherbird.committing_encrypt(b"meet at dawn", key, b"thread 7")
print(cipherbird.committing_decrypt(box, key, b"thread 7"))

public, secret = cipherbird.hybrid_sig_keygen()
signature = cipherbird.hybrid_sig_sign(b"release 2.0.0", secret)
print(cipherbird.hybrid_sig_verify(b"release 2.0.0", signature, public))

pk, sk = cipherbird.hybrid_kem_keygen()
ciphertext, shared = cipherbird.hybrid_kem_encapsulate(pk)
print(shared == cipherbird.hybrid_kem_decapsulate(ciphertext, sk))

salt = cipherbird.random_bytes(16)
derived = cipherbird.argon2id_derive("correct horse battery staple", salt)
print(len(derived), cipherbird.sha256(b"abc").hex()[:16])
