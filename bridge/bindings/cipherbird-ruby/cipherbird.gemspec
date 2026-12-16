Gem::Specification.new do |s|
  s.name        = 'cipherbird'
  s.version     = '2.0.3'
  s.summary     = 'CipherBird for Ruby over FFI: AEAD, Argon2id, Ed25519 and the hybrid post-quantum KEM and signature.'
  s.description = 'Ruby FFI bindings to the CipherBird engine: SHA-256, Argon2id, HKDF, ' \
                  'XChaCha20-Poly1305, AES-256-GCM and key-committing AEAD, MolecularVault, ' \
                  'Ed25519, the X25519 plus ML-KEM-768 hybrid KEM, the Ed25519 plus ML-DSA-65 ' \
                  'hybrid signature and composable recipes.'
  s.authors     = ['Crdzbird']
  s.homepage    = 'https://github.com/Crdzbird/CipherBird'
  s.license     = 'MIT'

  # scripts/release/pack_gems.sh names the platform of the engine inside.
  platform = ENV.fetch('CIPHERBIRD_GEM_PLATFORM', 'ruby')
  s.platform = platform
  # Ruby for Windows uses the UCRT since 3.1, and RubyGems tells glibc from
  # musl since 3.3.22.
  s.required_ruby_version = platform.include?('ucrt') ? '>= 3.1' : '>= 3.0'
  s.required_rubygems_version = '>= 3.3.22' if platform.end_with?('linux-gnu')

  s.metadata = {
    'homepage_uri' => 'https://github.com/Crdzbird/CipherBird',
    'source_code_uri' => 'https://github.com/Crdzbird/CipherBird/tree/main/bridge/bindings/cipherbird-ruby',
    'changelog_uri' => 'https://github.com/Crdzbird/CipherBird/blob/main/bridge/bindings/cipherbird-ruby/CHANGELOG.md',
    'bug_tracker_uri' => 'https://github.com/Crdzbird/CipherBird/issues',
    'rubygems_mfa_required' => 'true'
  }

  s.files = Dir['lib/**/*'].select { |f| File.file?(f) } + Dir['{README.md,CHANGELOG.md,LICENSE,NOTICE}']
  s.require_paths = ['lib']

  s.add_dependency 'ffi', '~> 1.16'
end
