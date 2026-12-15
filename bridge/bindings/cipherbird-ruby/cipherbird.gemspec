Gem::Specification.new do |s|
  s.name        = 'cipherbird'
  s.version     = '2.0.1'
  s.summary     = 'CipherBird for Ruby over FFI: AEAD, Argon2id, Ed25519 and the hybrid post-quantum KEM and signature.'
  s.description = 'Ruby FFI bindings to the CipherBird engine: SHA-256, Argon2id, HKDF, ' \
                  'XChaCha20-Poly1305, AES-256-GCM and key-committing AEAD, MolecularVault, ' \
                  'Ed25519, the X25519 plus ML-KEM-768 hybrid KEM, the Ed25519 plus ML-DSA-65 ' \
                  'hybrid signature and composable recipes.'
  s.authors     = ['Crdzbird']
  s.homepage    = 'https://github.com/Crdzbird/CipherBird'
  s.license     = 'MIT'
  s.required_ruby_version = '>= 3.0'
  s.metadata = {
    'homepage_uri' => 'https://github.com/Crdzbird/CipherBird',
    'source_code_uri' => 'https://github.com/Crdzbird/CipherBird/tree/main/bridge/bindings/cipherbird-ruby',
    'bug_tracker_uri' => 'https://github.com/Crdzbird/CipherBird/issues',
    'rubygems_mfa_required' => 'true'
  }

  s.files = Dir['lib/**/*'] + ['README.md']
  s.require_paths = ['lib']

  s.add_dependency 'ffi', '~> 1.16'
end
