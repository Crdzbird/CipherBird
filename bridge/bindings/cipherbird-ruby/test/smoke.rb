$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'cipherbird'

pass = 0; fail = 0
ck = ->(label, ok) { puts "  #{ok ? 'ok  ' : 'FAIL'} #{label}"; ok ? pass += 1 : fail += 1 }

# The CipherBird::Error the block raises, or nil if it raises none.
error_of = lambda do |&blk|
  blk.call
  nil
rescue CipherBird::Error => e
  e
end

CipherBird.init
ck.call('version is MAJOR.MINOR.PATCH', CipherBird.version.match?(/\A\d+\.\d+\.\d+\z/))
ck.call('ABI major is 4', CipherBird.abi_major == 4)

draws = []
quiet = nil
if CipherBird.true_random_available?
  quiet = error_of.call do
    draws << CipherBird.true_random_bytes(32) << CipherBird.true_random_bytes(48)
  end
end
unless quiet.nil?
  ck.call('a machine with too little noise is refused and told why',
          quiet.status == CipherBird::Status::E_FAILED &&
          quiet.message.match?(/is not usable|failed its health tests/))
end
if draws.length == 2
  t1, t2 = draws
  ck.call('true random returns the length asked for', t1.bytesize == 32 && t2.bytesize == 48)
  ck.call('two true random draws differ', t1 != t2[0, 32])
end
e = error_of.call { CipherBird.true_random_bytes(0) }
ck.call('true random refuses an empty request', !e.nil?)

sha = CipherBird.sha256('abc').unpack1('H*')
ck.call('SHA-256("abc") KAT',
        sha == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')

pub, sec = CipherBird.hybrid_kem_keygen
ct, ss   = CipherBird.hybrid_kem_encapsulate(pub)
ss2      = CipherBird.hybrid_kem_decapsulate(ct, sec)
ck.call('Hybrid X25519+ML-KEM-768 round-trip', ss == ss2 && ss.bytesize == 32)

key = (0...32).to_a.pack('C*')
e = error_of.call { CipherBird.xchacha20_encrypt('pt', key[0, 16]) }
ck.call('wrong-length key raises E_ARGUMENT',
        !e.nil? && e.status == CipherBird::Status::E_ARGUMENT && e.status_name == 'CIPHERBIRD_E_ARGUMENT')
ck.call('error message is non-empty ASCII', !e.nil? && !e.engine_message.empty? && e.engine_message.ascii_only?)
ck.call('CipherBird::Error is a RuntimeError', e.is_a?(RuntimeError))

env = CipherBird.xchacha20_encrypt('secret', key, 'aad').dup
env.setbyte(env.bytesize - 1, env.getbyte(env.bytesize - 1) ^ 1)
e = error_of.call { CipherBird.xchacha20_decrypt(env, key, 'aad') }
ck.call('tampered AEAD ciphertext raises E_VERIFY', !e.nil? && e.status == CipherBird::Status::E_VERIFY)
e = error_of.call { CipherBird.aes256gcm_decrypt(CipherBird.aes256gcm_encrypt('secret', key, 'a'), key, 'b') }
ck.call('AES-GCM wrong AAD raises E_VERIFY', !e.nil? && e.status == CipherBird::Status::E_VERIFY)

epk, esk = CipherBird.ed25519_keygen
sig = CipherBird.ed25519_sign('msg', esk).dup
ck.call('valid Ed25519 signature verifies', CipherBird.ed25519_verify('msg', sig, epk) == true)
sig.setbyte(0, sig.getbyte(0) ^ 1)
ck.call('corrupted Ed25519 signature returns false', CipherBird.ed25519_verify('msg', sig, epk) == false)
ck.call('wrong-length public key returns false', CipherBird.ed25519_verify('msg', sig, epk[0, 31]) == false)
e = error_of.call { CipherBird.ed25519_keygen_from_seed('short') }
ck.call('short Ed25519 seed raises E_ARGUMENT', !e.nil? && e.status == CipherBird::Status::E_ARGUMENT)

e = error_of.call { CipherBird.key_from_file_deterministic('/nonexistent/cipherbird/file.png') }
ck.call('missing key file raises a typed error', !e.nil? && e.status != CipherBird::Status::OK)
ck.call('status_name names a code', CipherBird.status_name(CipherBird::Status::E_VERIFY) == 'CIPHERBIRD_E_VERIFY')

puts "\ncipherbird Ruby smoke: #{fail.zero? ? 'OK' : 'FAILED'} (#{pass} passed, #{fail} failed)"
exit(fail.zero? ? 0 : 1)
