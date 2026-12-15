require 'cipherbird'

CipherBird.init
puts CipherBird.version

key = CipherBird::Secret.new(CipherBird.random_bytes(32))
box = CipherBird.committing_encrypt('meet at dawn', key.bytes, 'thread 7')
puts CipherBird.committing_decrypt(box, key.bytes, 'thread 7')

public_key, secret_key = CipherBird.hybrid_sig_keygen
signature = CipherBird.hybrid_sig_sign('release 2.0.0', secret_key)
puts CipherBird.hybrid_sig_verify('release 2.0.0', signature, public_key)

pk, sk = CipherBird.hybrid_kem_keygen
ciphertext, shared = CipherBird.hybrid_kem_encapsulate(pk)
puts shared == CipherBird.hybrid_kem_decapsulate(ciphertext, sk)

salt = CipherBird.random_bytes(16)
derived = CipherBird.argon2id_derive('correct horse', salt, ops: 3, memory_bytes: 128 * 1024 * 1024)
puts derived.bytesize

recipe = CipherBird.maximum_security.with_passphrase('correct horse')
envelope = recipe.seal('secret')
puts recipe.open(envelope)

begin
  CipherBird.committing_decrypt(box, CipherBird.random_bytes(32), 'thread 7')
rescue CipherBird::Error => e
  puts e.status == CipherBird::Status::E_VERIFY
  puts e.message
end
key.wipe
