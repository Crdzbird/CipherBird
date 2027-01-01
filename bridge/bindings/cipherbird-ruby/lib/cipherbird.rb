# CipherBird for Ruby: FFI bindings over the C ABI (v4).
#
# The native library is bundled in the gem under lib/cipherbird/native/<plat>-<arch>/
# and loaded automatically; consumers never provide a path:
#
#   require 'cipherbird'
#   CipherBird.init
#   CipherBird.version                                # => "4.0.0"
#   CipherBird.sha256('abc').unpack1('H*')
#   pub, sec = CipherBird.hybrid_kem_keygen
#   ct, ss   = CipherBird.hybrid_kem_encapsulate(pub)
#   ss2      = CipherBird.hybrid_kem_decapsulate(ct, sec)
#
# Errors: a failed engine call raises CipherBird::Error (a RuntimeError) with
# +status+ (the CryptoStatus code; compare it with CipherBird::Status, for
# example Status::E_VERIFY for a tampered ciphertext or Status::E_ARGUMENT for
# a key of the wrong size), +status_name+ ("CIPHERBIRD_E_VERIFY") and
# +engine_message+ (the engine's ASCII description). Signature checks keep
# returning a boolean: false for an invalid signature.

require 'ffi'

module CipherBird
  VERSION = '2.1.0'

  module Native
    extend FFI::Library

    def self._lib_path
      %w[CIPHERBIRD_LIBRARY CRYPTOLIB_DYLIB].each do |var|
        return ENV[var] if ENV[var] && !ENV[var].empty?
      end
      os = case RbConfig::CONFIG['host_os']
           when /darwin/ then 'darwin'
           when /mingw|mswin|cygwin/ then 'win32'
           else 'linux'
           end
      arch = case RbConfig::CONFIG['host_cpu']
             when /x86_64|amd64/ then 'x64'
             when /arm64|aarch64/ then 'arm64'
             else RbConfig::CONFIG['host_cpu']
             end
      ext = case os
            when 'darwin' then 'dylib'
            when 'win32'  then 'dll'
            else 'so'
            end
      path = File.join(__dir__, 'cipherbird', 'native', "#{os}-#{arch}", "libcipherbird.#{ext}")
      return path if File.file?(path)
      raise LoadError, "cipherbird: this installation has no engine for #{os}-#{arch}. Install the gem " \
                       'from RubyGems, or set CIPHERBIRD_LIBRARY to the engine file (see the README).'
    end

    ffi_lib _lib_path

    class CryptoBuffer < FFI::Struct
      layout :data, :pointer, :len, :size_t
    end
    class CryptoKeyPair < FFI::Struct
      layout :public_key, CryptoBuffer, :secret_key, CryptoBuffer
    end
    class CryptoKemEncapsResult < FFI::Struct
      layout :ciphertext, CryptoBuffer, :shared_secret, CryptoBuffer
    end

    # ABI v4: every fallible function returns a CryptoStatus (int32) and
    # writes its result through a trailing out-parameter.
    attach_function :cipherbird_init,    [], :int32
    attach_function :cipherbird_version, [], :string
    attach_function :cipherbird_abi_version, [], :uint32
    attach_function :cipherbird_last_error, [], :string
    attach_function :cipherbird_status_name, [:int32], :string
    attach_function :cipherbird_random_bytes, [:size_t, :pointer], :int32
    attach_function :cipherbird_true_random_bytes, [:size_t, :pointer], :int32
    attach_function :cipherbird_true_random_available, [], :int32
    attach_function :cipherbird_sha256,  [:pointer, :size_t, :pointer], :int32
    attach_function :cipherbird_hybrid_kem_keygen,      [:pointer], :int32
    attach_function :cipherbird_hybrid_kem_encapsulate, [:pointer, :size_t, :pointer], :int32
    attach_function :cipherbird_hybrid_kem_decapsulate, [:pointer, :size_t, :pointer, :size_t, :pointer], :int32
    attach_function :cipherbird_buffer_free,     [:pointer], :void
    attach_function :cipherbird_keypair_free,    [:pointer], :void
    attach_function :cipherbird_kem_encaps_free, [:pointer], :void

    # Primitives the composable Recipe pipeline is built from.
    AEAD = [:pointer, :size_t, :pointer, :size_t, :pointer, :size_t, :pointer].freeze
    attach_function :cipherbird_argon2id_derive, [:pointer, :pointer, :size_t, :size_t, :uint64, :size_t, :pointer], :int32
    attach_function :cipherbird_hkdf_derive, [:pointer, :size_t, :pointer, :size_t, :pointer, :size_t, :size_t, :pointer], :int32
    attach_function :cipherbird_xchacha20_encrypt, AEAD, :int32
    attach_function :cipherbird_xchacha20_decrypt, AEAD, :int32
    attach_function :cipherbird_aes256gcm_encrypt, AEAD, :int32
    attach_function :cipherbird_aes256gcm_decrypt, AEAD, :int32
    attach_function :cipherbird_committing_encrypt, AEAD, :int32
    attach_function :cipherbird_committing_decrypt, AEAD, :int32
    attach_function :cipherbird_molecular_seal_with_key, AEAD, :int32
    attach_function :cipherbird_molecular_open_with_key, AEAD, :int32
    attach_function :cipherbird_ed25519_keygen, [:pointer], :int32
    attach_function :cipherbird_ed25519_keygen_from_seed, [:pointer, :size_t, :pointer], :int32
    attach_function :cipherbird_ed25519_sign, [:pointer, :size_t, :pointer, :size_t, :pointer], :int32
    attach_function :cipherbird_ed25519_verify, [:pointer, :size_t, :pointer, :size_t, :pointer, :size_t], :int32
    attach_function :cipherbird_hybrid_sig_keygen, [:pointer], :int32
    attach_function :cipherbird_hybrid_sig_sign, [:pointer, :size_t, :pointer, :size_t, :pointer], :int32
    attach_function :cipherbird_hybrid_sig_verify, [:pointer, :size_t, :pointer, :size_t, :pointer, :size_t], :int32
    attach_function :cipherbird_entropy_from_file_deterministic, [:string, :pointer], :int32
    attach_function :cipherbird_entropy_symmetric_key, [:pointer, :pointer], :int32
    attach_function :cipherbird_entropy_free, [:pointer], :void
    attach_function :cipherbird_stego_embed, [:string, :pointer, :size_t, :string], :int32
    attach_function :cipherbird_stego_extract, [:string, :pointer], :int32
    attach_function :cipherbird_fec_encode, [:pointer, :size_t, :int, :pointer], :int32
    attach_function :cipherbird_fec_decode, [:pointer, :size_t, :int, :size_t, :pointer], :int32
  end

  # The engine's CryptoStatus codes (docs/ABI_V4.md).
  module Status
    OK            = 0
    E_ARGUMENT    = 1
    E_VERIFY      = 2
    E_FORMAT      = 3
    E_UNAVAILABLE = 4
    E_NOMEM       = 5
    E_BUFFER      = 6
    E_STATE       = 7
    E_IO          = 8
    E_LIMIT       = 9
    E_FAILED      = 10
    E_INTERNAL    = 11
  end

  # A failed engine call. +status+ is the CryptoStatus code (compare it with
  # the CipherBird::Status constants), +status_name+ its name such as
  # "CIPHERBIRD_E_VERIFY", and +engine_message+ the engine's description from
  # cipherbird_last_error. A RuntimeError, so existing rescues keep working.
  class Error < RuntimeError
    # +engine_message+ is the engine's description without the status name;
    # +message+ (from Exception) is "STATUS_NAME: engine_message".
    attr_reader :status, :status_name, :engine_message

    def initialize(status, status_name, engine_message)
      @status = status
      @status_name = status_name
      @engine_message = engine_message
      super(engine_message.empty? ? status_name : "#{status_name}: #{engine_message}")
    end
  end

  # Helpers
  def self._error(status)
    message = Native.cipherbird_last_error.to_s
    Error.new(status, Native.cipherbird_status_name(status).to_s, message)
  end

  # Raise CipherBird::Error for a nonzero status. Called right after the
  # engine call on the same thread, so the thread-local message is current.
  def self._check(status)
    raise _error(status) unless status.zero?
  end

  # A check's status as a boolean: OK is true; E_VERIFY and E_ARGUMENT (a
  # key or signature of the wrong size, which returned false before ABI v4)
  # are false; anything else raises.
  def self._verdict(status)
    return true if status.zero?
    return false if [Status::E_VERIFY, Status::E_ARGUMENT].include?(status)
    raise _error(status)
  end

  def self._read_buf(cb)
    return ''.b if cb[:data].null? || cb[:len].zero?
    cb[:data].read_bytes(cb[:len])
  end

  # Call +fn+ with +args+ plus a CryptoBuffer out-parameter; raise on failure,
  # otherwise return the bytes and wipe and free the native buffer.
  def self._call_buf(fn, *args)
    out = Native::CryptoBuffer.new
    _check(Native.send(fn, *args, out.to_ptr))
    begin
      _read_buf(out)
    ensure
      Native.cipherbird_buffer_free(out.to_ptr)
    end
  end

  # Call +fn+ with +args+ plus a CryptoKeyPair out-parameter => [public, secret].
  def self._call_keypair(fn, *args)
    kp = Native::CryptoKeyPair.new
    _check(Native.send(fn, *args, kp.to_ptr))
    begin
      [_read_buf(kp[:public_key]), _read_buf(kp[:secret_key])]
    ensure
      Native.cipherbird_keypair_free(kp.to_ptr)
    end
  end

  # A native copy of caller bytes. Release it with _wipe, which overwrites the
  # block with zeros before the pointer is collected, so key and password
  # copies handed to the engine do not linger.
  def self._u8p(bytes, nul: false)
    size = bytes.bytesize + (nul ? 1 : 0)
    p = FFI::MemoryPointer.new(:uint8, [size, 1].max)
    p.put_bytes(0, bytes)
    p.put_uint8(bytes.bytesize, 0) if nul
    p
  end

  def self._wipe(p)
    p.put_bytes(0, "\0".b * p.size)
    p.free
  end

  # Native copies of each argument, wiped and freed when the block returns.
  def self._scratch(*values)
    ptrs = values.map { |v| _u8p(v) }
    yield(*ptrs)
  ensure
    ptrs&.each { |p| _wipe(p) }
  end

  # Secret material with a definite end of life: wipe overwrites the bytes
  # with zeros and every later access raises, so a key copy cannot linger
  # unnoticed.
  class Secret
    def initialize(bytes)
      @bytes = bytes.b.dup
      @wiped = false
    end

    # The bytes; raises once the secret is wiped.
    def bytes
      raise 'cipherbird: this secret was wiped' if @wiped
      @bytes
    end

    # Whether wipe has run.
    def wiped? = @wiped

    # Overwrites the bytes with zeros; later calls to bytes raise.
    def wipe
      return if @wiped
      @wiped = true
      @bytes.bytesize.times { |i| @bytes.setbyte(i, 0) }
      nil
    end
  end

  # Public API
  # Initializes the engine. Call it once before anything else; calling it
  # again is harmless.
  def self.init
    _check(Native.cipherbird_init)
  end

  # The engine version, such as "4.0.0".
  def self.version
    Native.cipherbird_version
  end

  # The engine's ABI version: major in the high 16 bits, minor in the low.
  def self.abi_version = Native.cipherbird_abi_version

  # The engine's ABI major version (4 for the v4 status-code ABI).
  def self.abi_major = abi_version >> 16

  # The name of a status code, such as "CIPHERBIRD_E_VERIFY".
  def self.status_name(status) = Native.cipherbird_status_name(status)

  # +n+ bytes from the operating system's CSPRNG.
  def self.random_bytes(n)
    _call_buf(:cipherbird_random_bytes, n)
  end

  # Whether this platform can measure physical noise for true_random_bytes.
  def self.true_random_available?
    Native.cipherbird_true_random_available == 1
  end

  # +n+ bytes (1 to 65536) made from physical noise measured during the call:
  # processor timing, health-tested, extracted and mixed with the system
  # generator, so never weaker than random_bytes. About 2 ms plus 1 ms per 32
  # bytes: use it for keys and seeds. Raises CipherBird::Error where the
  # platform cannot measure noise or the noise fails its tests.
  def self.true_random_bytes(n)
    _call_buf(:cipherbird_true_random_bytes, n)
  end

  # SHA-256 digest of +msg+ (32 bytes).
  def self.sha256(msg)
    bytes = msg.b
    _call_buf(:cipherbird_sha256, _u8p(bytes), bytes.bytesize)
  end

  # X25519 + ML-KEM-768 hybrid KEM keypair => [public, secret].
  def self.hybrid_kem_keygen
    _call_keypair(:cipherbird_hybrid_kem_keygen)
  end

  # Encapsulates to a hybrid public key => [ciphertext, 32-byte shared secret].
  def self.hybrid_kem_encapsulate(public_key)
    p = _u8p(public_key)
    r = Native::CryptoKemEncapsResult.new
    _check(Native.cipherbird_hybrid_kem_encapsulate(p, public_key.bytesize, r.to_ptr))
    begin
      [_read_buf(r[:ciphertext]), _read_buf(r[:shared_secret])]
    ensure
      Native.cipherbird_kem_encaps_free(r.to_ptr)
    end
  end

  # Recovers the 32-byte shared secret from +ct+ with the hybrid secret key.
  def self.hybrid_kem_decapsulate(ct, sec)
    _scratch(ct, sec) do |cp, sp|
      _call_buf(:cipherbird_hybrid_kem_decapsulate, cp, ct.bytesize, sp, sec.bytesize)
    end
  end

  # Primitives used by Recipe

  # Stretch a passphrase into a key with Argon2id. The NUL-terminated copy
  # handed to the engine is wiped afterwards; a Ruby String may still hold the
  # passphrase, so prefer passing a binary String you clear yourself.
  def self.argon2id_derive(password, salt, key_len: 32, ops: 2, memory_bytes: 67_108_864)
    s = salt.b
    pw = _u8p(password.b, nul: true)
    sp = _u8p(s)
    begin
      _call_buf(:cipherbird_argon2id_derive, pw, sp, s.bytesize, key_len, ops, memory_bytes)
    ensure
      _wipe(pw)
      _wipe(sp)
    end
  end

  # One-shot HKDF: extract + expand to +out_len+ bytes.
  def self.hkdf_derive(ikm, salt: ''.b, info: ''.b, out_len: 32)
    i = ikm.b; s = salt.b; f = info.b
    _scratch(i, s, f) do |ip, sp, fp|
      _call_buf(:cipherbird_hkdf_derive, ip, i.bytesize, sp, s.bytesize, fp, f.bytesize, out_len)
    end
  end

  def self._aead(fn, data, key, aad)
    d = data.b; k = key.b; a = aad.b
    _scratch(d, k, a) do |dp, kp, ap|
      _call_buf(fn, dp, d.bytesize, kp, k.bytesize, ap, a.bytesize)
    end
  end

  # AEAD with a 32-byte key; +aad+ is authenticated but not encrypted. Each
  # encrypt draws a fresh nonce and prepends it; each decrypt raises
  # CipherBird::Error with Status::E_VERIFY for a wrong key, a wrong +aad+ or
  # a changed ciphertext. committing_* also bind the ciphertext to exactly one
  # key; molecular_* are the MolecularVault cascade under a raw 32-byte key.
  def self.xchacha20_encrypt(pt, key, aad = ''.b) = _aead(:cipherbird_xchacha20_encrypt, pt, key, aad)
  def self.xchacha20_decrypt(ct, key, aad = ''.b) = _aead(:cipherbird_xchacha20_decrypt, ct, key, aad)
  def self.aes256gcm_encrypt(pt, key, aad = ''.b) = _aead(:cipherbird_aes256gcm_encrypt, pt, key, aad)
  def self.aes256gcm_decrypt(ct, key, aad = ''.b) = _aead(:cipherbird_aes256gcm_decrypt, ct, key, aad)
  def self.committing_encrypt(pt, key, aad = ''.b) = _aead(:cipherbird_committing_encrypt, pt, key, aad)
  def self.committing_decrypt(ct, key, aad = ''.b) = _aead(:cipherbird_committing_decrypt, ct, key, aad)
  def self.molecular_seal_with_key(pt, key, aad = ''.b) = _aead(:cipherbird_molecular_seal_with_key, pt, key, aad)
  def self.molecular_open_with_key(ct, key, aad = ''.b) = _aead(:cipherbird_molecular_open_with_key, ct, key, aad)

  # Ed25519 keypair from the OS CSPRNG => [public, secret].
  def self.ed25519_keygen = _call_keypair(:cipherbird_ed25519_keygen)

  # Ed25519 keypair derived deterministically from a 32-byte seed.
  def self.ed25519_keygen_from_seed(seed)
    s = seed.b
    _scratch(s) { |sp| _call_keypair(:cipherbird_ed25519_keygen_from_seed, sp, s.bytesize) }
  end

  # Ed25519 signature. +secret_key+ is the 64-byte secret, not the seed.
  def self.ed25519_sign(msg, secret_key)
    m = msg.b; s = secret_key.b
    _scratch(m, s) { |mp, sp| _call_buf(:cipherbird_ed25519_sign, mp, m.bytesize, sp, s.bytesize) }
  end

  # Verify an Ed25519 signature: true if valid, false if not (or if a key or
  # signature has the wrong size). Raises CipherBird::Error for other failures.
  def self.ed25519_verify(msg, sig, public_key)
    m = msg.b; g = sig.b; p = public_key.b
    _verdict(Native.cipherbird_ed25519_verify(_u8p(m), m.bytesize, _u8p(g), g.bytesize, _u8p(p), p.bytesize))
  end

  # Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families.
  def self.hybrid_sig_keygen = _call_keypair(:cipherbird_hybrid_sig_keygen)

  # Signs +msg+ with the hybrid secret key.
  def self.hybrid_sig_sign(msg, secret_key)
    m = msg.b; s = secret_key.b
    _scratch(m, s) { |mp, sp| _call_buf(:cipherbird_hybrid_sig_sign, mp, m.bytesize, sp, s.bytesize) }
  end

  # Verify a hybrid signature; both legs must hold. False for an invalid or
  # wrong-size signature or key; raises CipherBird::Error for other failures.
  def self.hybrid_sig_verify(msg, sig, public_key)
    m = msg.b; g = sig.b; p = public_key.b
    _verdict(Native.cipherbird_hybrid_sig_verify(_u8p(m), m.bytesize, _u8p(g), g.bytesize, _u8p(p), p.bytesize))
  end

  # Derive a 32-byte key deterministically from a media file - "the file is the
  # key". Reproducible on any machine; nothing is stored.
  #
  # Uses the deterministic entropy path deliberately: key_from_file mixes in
  # fresh system entropy and so could never reopen its own envelope.
  def self.key_from_file_deterministic(path)
    out = FFI::MemoryPointer.new(:pointer)
    _check(Native.cipherbird_entropy_from_file_deterministic(path, out))
    h = out.read_pointer
    begin
      _call_buf(:cipherbird_entropy_symmetric_key, h)
    ensure
      Native.cipherbird_entropy_free(h)
    end
  end

  # Hide +payload+ inside a media carrier.
  def self.stego_embed(cover_path, payload, output_path)
    p = payload.b
    _check(Native.cipherbird_stego_embed(cover_path, _u8p(p), p.bytesize, output_path))
    nil
  end

  # Recover a payload hidden by stego_embed.
  def self.stego_extract(stego_path) = _call_buf(:cipherbird_stego_extract, stego_path)

  # Forward-error-correct +data+ under a FecScheme value.
  def self.fec_encode(data, scheme)
    d = data.b
    _call_buf(:cipherbird_fec_encode, _u8p(d), d.bytesize, scheme)
  end

  # Reverse fec_encode, recovering +original_length+ bytes.
  def self.fec_decode(data, scheme, original_length)
    d = data.b
    _call_buf(:cipherbird_fec_decode, _u8p(d), d.bytesize, scheme, original_length)
  end
end

require_relative 'cipherbird/security'
