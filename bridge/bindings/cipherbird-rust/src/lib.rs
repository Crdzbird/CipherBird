//! CipherBird for Rust: safe wrappers over the C ABI (v4).
//!
//! ```no_run
//! cipherbird::init();
//! assert_eq!(cipherbird::version(), "4.0.0");
//! let (pub_, sec) = cipherbird::hybrid_kem_keygen();
//! let (ct, ss)   = cipherbird::hybrid_kem_encapsulate(&pub_).unwrap();
//! let ss2        = cipherbird::hybrid_kem_decapsulate(&ct, &sec).unwrap();
//! assert_eq!(ss, ss2);
//! ```
//!
//! # Errors
//!
//! A failed engine call returns [`Error`], which carries `status` (the
//! CryptoStatus code; compare it with the constants in [`status`], for example
//! [`status::E_VERIFY`] for a tampered ciphertext or [`status::E_ARGUMENT`]
//! for a key of the wrong size), `status_name` (`"CIPHERBIRD_E_VERIFY"`) and
//! `message` (the engine's ASCII description). `Error` converts into `String`,
//! so `?` keeps working in functions that return `Result<_, String>`, such as
//! the [`ProtectionLayer`] and [`SignatureScheme`] traits.
//!
//! ```no_run
//! let err = cipherbird::xchacha20_encrypt(b"pt", &[0u8; 16], b"").unwrap_err();
//! assert_eq!(err.status, cipherbird::status::E_ARGUMENT);
//! ```

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};

/// The engine's CryptoStatus codes (docs/ABI_V4.md). New codes may be added
/// in a minor version; treat an unknown nonzero code as a failure.
pub mod status {
    /// Success.
    pub const OK: i32 = 0;
    /// An argument is wrong: a NULL pointer, a size, a range, a selector or a name.
    pub const E_ARGUMENT: i32 = 1;
    /// A check did not hold: a signature, MAC, tag, key, passphrase or token.
    pub const E_VERIFY: i32 = 2;
    /// Input is malformed: magic, version, length or encoding.
    pub const E_FORMAT: i32 = 3;
    /// Not in this build profile, or the platform lacks it.
    pub const E_UNAVAILABLE: i32 = 4;
    /// An allocation failed.
    pub const E_NOMEM: i32 = 5;
    /// A caller buffer is too small.
    pub const E_BUFFER: i32 = 6;
    /// A handle is in the wrong state, or the engine is not initialized.
    pub const E_STATE: i32 = 7;
    /// A file could not be read or written.
    pub const E_IO: i32 = 8;
    /// A size, counter or capacity limit was exceeded.
    pub const E_LIMIT: i32 = 9;
    /// The operation failed for another reason; see the message.
    pub const E_FAILED: i32 = 10;
    /// An unexpected internal error.
    pub const E_INTERNAL: i32 = 11;
}

/// A failed engine call: the status code, its name and the engine's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// The CryptoStatus code, one of the [`status`] constants.
    pub status: i32,
    /// The code's name, such as `"CIPHERBIRD_E_VERIFY"`.
    pub status_name: String,
    /// The engine's description of the failure (plain ASCII, not a stable interface).
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() { return f.write_str(&self.status_name); }
        write!(f, "{}: {}", self.status_name, self.message)
    }
}

impl std::error::Error for Error {}

impl From<Error> for String {
    fn from(e: Error) -> String { e.to_string() }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CryptoBuffer { data: *mut u8, len: usize }

impl CryptoBuffer {
    const fn zeroed() -> Self { CryptoBuffer { data: std::ptr::null_mut(), len: 0 } }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CryptoKeyPair { public_key: CryptoBuffer, secret_key: CryptoBuffer }

#[repr(C)]
#[derive(Copy, Clone)]
struct CryptoKemEncapsResult { ciphertext: CryptoBuffer, shared_secret: CryptoBuffer }

type Status = i32;
type Buf = *mut CryptoBuffer;

#[cfg_attr(windows, link(name = "cipherbird", kind = "raw-dylib"))]
extern "C" {
    fn cipherbird_init() -> Status;
    fn cipherbird_version() -> *const c_char;
    fn cipherbird_abi_version() -> u32;
    fn cipherbird_last_error() -> *const c_char;
    fn cipherbird_status_name(status: Status) -> *const c_char;
    fn cipherbird_random_bytes(n: usize, out: Buf) -> Status;
    fn cipherbird_true_random_bytes(n: usize, out: Buf) -> Status;
    fn cipherbird_true_random_available() -> c_int;
    fn cipherbird_sha256(msg: *const u8, len: usize, out: Buf) -> Status;

    fn cipherbird_hybrid_kem_keygen(out: *mut CryptoKeyPair) -> Status;
    fn cipherbird_hybrid_kem_encapsulate(pk: *const u8, len: usize,
                                        out: *mut CryptoKemEncapsResult) -> Status;
    fn cipherbird_hybrid_kem_decapsulate(ct: *const u8, ct_len: usize,
                                        sk: *const u8, sk_len: usize, out: Buf) -> Status;

    fn cipherbird_buffer_free(buf: *mut CryptoBuffer);
    fn cipherbird_keypair_free(kp: *mut CryptoKeyPair);
    fn cipherbird_kem_encaps_free(r: *mut CryptoKemEncapsResult);

    fn cipherbird_argon2id_derive(password: *const c_char, salt: *const u8, salt_len: usize,
                                 key_len: usize, ops: u64, mem: usize, out: Buf) -> Status;
    fn cipherbird_hkdf_derive(ikm: *const u8, ikm_len: usize, salt: *const u8, salt_len: usize,
                             info: *const u8, info_len: usize, out_len: usize, out: Buf) -> Status;
    fn cipherbird_xchacha20_encrypt(pt: *const u8, pt_len: usize, key: *const u8, key_len: usize,
                                   aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_xchacha20_decrypt(ct: *const u8, ct_len: usize, key: *const u8, key_len: usize,
                                   aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_aes256gcm_encrypt(pt: *const u8, pt_len: usize, key: *const u8, key_len: usize,
                                   aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_aes256gcm_decrypt(ct: *const u8, ct_len: usize, key: *const u8, key_len: usize,
                                   aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_committing_encrypt(pt: *const u8, pt_len: usize, key: *const u8, key_len: usize,
                                    aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_committing_decrypt(ct: *const u8, ct_len: usize, key: *const u8, key_len: usize,
                                    aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_molecular_seal_with_key(pt: *const u8, pt_len: usize, key: *const u8, key_len: usize,
                                         aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_molecular_open_with_key(ct: *const u8, ct_len: usize, key: *const u8, key_len: usize,
                                         aad: *const u8, aad_len: usize, out: Buf) -> Status;
    fn cipherbird_ed25519_keygen(out: *mut CryptoKeyPair) -> Status;
    fn cipherbird_ed25519_keygen_from_seed(seed: *const u8, len: usize, out: *mut CryptoKeyPair) -> Status;
    fn cipherbird_ed25519_sign(msg: *const u8, msg_len: usize,
                              sk: *const u8, sk_len: usize, out: Buf) -> Status;
    fn cipherbird_ed25519_verify(msg: *const u8, msg_len: usize, sig: *const u8, sig_len: usize,
                                pk: *const u8, pk_len: usize) -> Status;
    fn cipherbird_hybrid_sig_keygen(out: *mut CryptoKeyPair) -> Status;
    fn cipherbird_hybrid_sig_sign(msg: *const u8, msg_len: usize,
                                 sk: *const u8, sk_len: usize, out: Buf) -> Status;
    fn cipherbird_hybrid_sig_verify(msg: *const u8, msg_len: usize, sig: *const u8, sig_len: usize,
                                   pk: *const u8, pk_len: usize) -> Status;
    fn cipherbird_entropy_from_file_deterministic(path: *const c_char, out: *mut *mut c_void) -> Status;
    fn cipherbird_entropy_symmetric_key(h: *mut c_void, out: Buf) -> Status;
    fn cipherbird_entropy_free(h: *mut c_void);
    fn cipherbird_stego_embed(cover: *const c_char, payload: *const u8, len: usize,
                             out: *const c_char) -> Status;
    fn cipherbird_stego_extract(path: *const c_char, out: Buf) -> Status;
    fn cipherbird_fec_encode(data: *const u8, len: usize, scheme: c_int, out: Buf) -> Status;
    fn cipherbird_fec_decode(data: *const u8, len: usize, scheme: c_int,
                            original_len: usize, out: Buf) -> Status;
}

unsafe fn static_str(p: *const c_char) -> String {
    if p.is_null() { return String::new(); }
    CStr::from_ptr(p).to_string_lossy().into_owned()
}

/// Map a status to `Ok(())` or an [`Error`]. The thread-local message is read
/// first, on the calling thread, right after the engine call.
fn check(s: Status) -> Result<(), Error> {
    if s == status::OK { return Ok(()); }
    let message = unsafe { static_str(cipherbird_last_error()) };
    let status_name = unsafe { static_str(cipherbird_status_name(s)) };
    Err(Error { status: s, status_name, message })
}

unsafe fn read_buf(b: CryptoBuffer) -> Vec<u8> {
    if b.data.is_null() || b.len == 0 { return Vec::new(); }
    std::slice::from_raw_parts(b.data, b.len).to_vec()
}

/// Run an engine call that writes a CryptoBuffer, and take its bytes (the
/// native buffer is wiped and freed).
unsafe fn call_buf(f: impl FnOnce(Buf) -> Status) -> Result<Vec<u8>, Error> {
    let mut out = CryptoBuffer::zeroed();
    check(f(&mut out))?;
    let bytes = read_buf(out);
    cipherbird_buffer_free(&mut out);
    Ok(bytes)
}

/// Run an engine call that writes a CryptoKeyPair => `(public, secret)`.
unsafe fn call_keypair(f: impl FnOnce(*mut CryptoKeyPair) -> Status) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut kp = CryptoKeyPair { public_key: CryptoBuffer::zeroed(), secret_key: CryptoBuffer::zeroed() };
    check(f(&mut kp))?;
    let pair = (read_buf(kp.public_key), read_buf(kp.secret_key));
    cipherbird_keypair_free(&mut kp);
    Ok(pair)
}

fn expect_keypair(r: Result<(Vec<u8>, Vec<u8>), Error>, what: &str) -> (Vec<u8>, Vec<u8>) {
    r.unwrap_or_else(|e| panic!("cipherbird: {what} failed: {e}"))
}

fn c_string(s: &str) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error {
        status: status::E_ARGUMENT,
        status_name: status_name(status::E_ARGUMENT),
        message: "string contains a NUL byte".into(),
    })
}

/// Initialise libsodium / liboqs runtime state. Idempotent.
///
/// # Panics
/// If the engine fails to initialise.
pub fn init() {
    if let Err(e) = check(unsafe { cipherbird_init() }) {
        panic!("cipherbird_init failed: {e}");
    }
}

/// The native library version string (e.g. `"4.0.0"`).
pub fn version() -> &'static str {
    unsafe { CStr::from_ptr(cipherbird_version()).to_str().unwrap_or("?") }
}

/// The engine's ABI version: the major in the high 16 bits, the minor in the low.
pub fn abi_version() -> u32 { unsafe { cipherbird_abi_version() } }

/// The engine's ABI major version (4 for the v4 status-code ABI).
pub fn abi_major() -> u32 { abi_version() >> 16 }

/// The name of a status code, such as `"CIPHERBIRD_E_VERIFY"`.
pub fn status_name(s: i32) -> String { unsafe { static_str(cipherbird_status_name(s)) } }

/// `n` cryptographically secure random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_random_bytes(n, o)) }
}

/// Whether this platform can measure physical noise for [`true_random_bytes`].
pub fn true_random_available() -> bool {
    unsafe { cipherbird_true_random_available() == 1 }
}

/// `n` bytes (1 to 65536) made from physical noise measured during the call:
/// processor timing, health-tested, extracted and mixed with the system
/// generator, so never weaker than [`random_bytes`]. It takes about 2 ms plus
/// 1 ms per 32 bytes: use it for keys and seeds.
///
/// # Errors
/// Where the platform cannot measure noise, the noise fails its tests, or `n`
/// is out of range.
pub fn true_random_bytes(n: usize) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_true_random_bytes(n, o)) }
}

/// SHA-256 digest of `msg` (32 bytes).
pub fn sha256(msg: &[u8]) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_sha256(msg.as_ptr(), msg.len(), o)) }
}

/// Generate an X25519 + ML-KEM-768 hybrid keypair => `(public, secret)`.
///
/// # Panics
/// If the engine cannot generate the pair (for example a build without PQ).
pub fn hybrid_kem_keygen() -> (Vec<u8>, Vec<u8>) {
    expect_keypair(unsafe { call_keypair(|o| cipherbird_hybrid_kem_keygen(o)) }, "hybrid_kem_keygen")
}

/// Encapsulate to a hybrid public key => `(ciphertext, 32-byte shared_secret)`.
pub fn hybrid_kem_encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    unsafe {
        let mut r = CryptoKemEncapsResult { ciphertext: CryptoBuffer::zeroed(), shared_secret: CryptoBuffer::zeroed() };
        check(cipherbird_hybrid_kem_encapsulate(public_key.as_ptr(), public_key.len(), &mut r))?;
        let ct = read_buf(r.ciphertext);
        let ss = read_buf(r.shared_secret);
        cipherbird_kem_encaps_free(&mut r);
        Ok((ct, ss))
    }
}

/// Recover the 32-byte shared secret from a hybrid ciphertext + secret key.
pub fn hybrid_kem_decapsulate(ciphertext: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, Error> {
    unsafe {
        call_buf(|o| cipherbird_hybrid_kem_decapsulate(
            ciphertext.as_ptr(), ciphertext.len(),
            secret_key.as_ptr(), secret_key.len(), o,
        ))
    }
}

macro_rules! aead_fn {
    ($name:ident, $c:ident, $doc:expr) => {
        #[doc = $doc]
        pub fn $name(data: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
            unsafe {
                call_buf(|o| $c(data.as_ptr(), data.len(), key.as_ptr(), key.len(),
                                aad.as_ptr(), aad.len(), o))
            }
        }
    };
}

aead_fn!(xchacha20_encrypt, cipherbird_xchacha20_encrypt, "XChaCha20-Poly1305 AEAD encryption.");
aead_fn!(xchacha20_decrypt, cipherbird_xchacha20_decrypt, "XChaCha20-Poly1305 AEAD decryption. Fails closed with `E_VERIFY`.");
aead_fn!(aes256gcm_encrypt, cipherbird_aes256gcm_encrypt, "AES-256-GCM AEAD encryption.");
aead_fn!(aes256gcm_decrypt, cipherbird_aes256gcm_decrypt, "AES-256-GCM AEAD decryption. Fails closed with `E_VERIFY`.");
aead_fn!(committing_encrypt, cipherbird_committing_encrypt, "Key-committing AEAD (UtC): binds the ciphertext to exactly one key.");
aead_fn!(committing_decrypt, cipherbird_committing_decrypt, "Key-committing AEAD decryption. Fails closed.");
aead_fn!(molecular_seal_with_key, cipherbird_molecular_seal_with_key, "MolecularVault cascade under a raw 32-byte master key.");
aead_fn!(molecular_open_with_key, cipherbird_molecular_open_with_key, "Open a MolecularVault envelope. Fails closed.");

/// Overwrites `bytes` with zeros in a way the optimiser keeps.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Secret material that is wiped when dropped. Derefs to the bytes.
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes ownership of `bytes`; they are wiped on drop.
    pub fn new(bytes: Vec<u8>) -> Self { Secret(bytes) }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] { &self.0 }

    /// Wipes now, ahead of the drop.
    pub fn wipe(&mut self) { wipe(&mut self.0); }
}

impl Drop for Secret {
    fn drop(&mut self) { wipe(&mut self.0); }
}

impl std::ops::Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}

impl From<Vec<u8>> for Secret {
    fn from(v: Vec<u8>) -> Self { Secret(v) }
}

/// Stretch a passphrase into a key with Argon2id. The NUL-terminated copy
/// handed to the engine is wiped afterwards.
pub fn argon2id_derive(password: &str, salt: &[u8], key_len: usize, ops: u64, memory_bytes: usize)
    -> Result<Vec<u8>, Error>
{
    argon2id_derive_bytes(password.as_bytes(), salt, key_len, ops, memory_bytes)
}

/// `argon2id_derive` for a passphrase held as bytes (which the caller can wipe).
pub fn argon2id_derive_bytes(password: &[u8], salt: &[u8], key_len: usize, ops: u64, memory_bytes: usize)
    -> Result<Vec<u8>, Error>
{
    if password.contains(&0) {
        return Err(Error {
            status: status::E_ARGUMENT,
            status_name: status_name(status::E_ARGUMENT),
            message: "argon2id: password must not contain a NUL byte".into(),
        });
    }
    let mut z = Vec::with_capacity(password.len() + 1);
    z.extend_from_slice(password);
    z.push(0);
    let r = unsafe { call_buf(|o| cipherbird_argon2id_derive(z.as_ptr() as *const c_char, salt.as_ptr(), salt.len(), key_len, ops, memory_bytes, o)) };
    wipe(&mut z);
    r
}

/// One-shot HKDF: extract + expand to `out_len` bytes.
pub fn hkdf_derive(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, Error> {
    unsafe {
        call_buf(|o| cipherbird_hkdf_derive(ikm.as_ptr(), ikm.len(), salt.as_ptr(), salt.len(),
                                           info.as_ptr(), info.len(), out_len, o))
    }
}

/// Ed25519 keypair from the OS CSPRNG => `(public, secret)`.
///
/// # Panics
/// If the engine cannot generate the pair.
pub fn ed25519_keygen() -> (Vec<u8>, Vec<u8>) {
    expect_keypair(unsafe { call_keypair(|o| cipherbird_ed25519_keygen(o)) }, "ed25519_keygen")
}

/// Ed25519 keypair derived deterministically from a 32-byte seed.
///
/// # Panics
/// If `seed` is not 32 bytes (`E_ARGUMENT`).
pub fn ed25519_keygen_from_seed(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    expect_keypair(unsafe { call_keypair(|o| cipherbird_ed25519_keygen_from_seed(seed.as_ptr(), seed.len(), o)) },
                   "ed25519_keygen_from_seed")
}

/// Ed25519 signature. `secret_key` is the 64-byte secret, not the seed.
pub fn ed25519_sign(msg: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_ed25519_sign(msg.as_ptr(), msg.len(), secret_key.as_ptr(), secret_key.len(), o)) }
}

/// Verify an Ed25519 signature: `true` only when the engine reports
/// `CIPHERBIRD_OK`. An invalid signature, a key or signature of the wrong
/// size, or any other failure is `false` (fail closed).
pub fn ed25519_verify(msg: &[u8], sig: &[u8], public_key: &[u8]) -> bool {
    unsafe {
        cipherbird_ed25519_verify(msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
                                 public_key.as_ptr(), public_key.len()) == status::OK
    }
}

/// Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families.
///
/// # Panics
/// If the engine cannot generate the pair (for example a build without PQ).
pub fn hybrid_sig_keygen() -> (Vec<u8>, Vec<u8>) {
    expect_keypair(unsafe { call_keypair(|o| cipherbird_hybrid_sig_keygen(o)) }, "hybrid_sig_keygen")
}

/// Hybrid Ed25519 + ML-DSA-65 signature.
pub fn hybrid_sig_sign(msg: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_hybrid_sig_sign(msg.as_ptr(), msg.len(), secret_key.as_ptr(), secret_key.len(), o)) }
}

/// Verify a hybrid signature; both legs must hold. `true` only for
/// `CIPHERBIRD_OK`; every other status is `false` (fail closed).
pub fn hybrid_sig_verify(msg: &[u8], sig: &[u8], public_key: &[u8]) -> bool {
    unsafe {
        cipherbird_hybrid_sig_verify(msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
                                    public_key.as_ptr(), public_key.len()) == status::OK
    }
}

/// Derive a 32-byte key deterministically from a media file - "the file is the
/// key". Reproducible on any machine; nothing is stored.
///
/// Uses the deterministic entropy path deliberately: `key_from_file` mixes in
/// fresh system entropy and so could never reopen its own envelope.
pub fn key_from_file_deterministic(path: &str) -> Result<Vec<u8>, Error> {
    let c = c_string(path)?;
    unsafe {
        let mut h: *mut c_void = std::ptr::null_mut();
        check(cipherbird_entropy_from_file_deterministic(c.as_ptr(), &mut h))?;
        let out = call_buf(|o| cipherbird_entropy_symmetric_key(h, o));
        cipherbird_entropy_free(h);
        out
    }
}

/// Hide `payload` inside a media carrier.
pub fn stego_embed(cover_path: &str, payload: &[u8], output_path: &str) -> Result<(), Error> {
    let c = c_string(cover_path)?;
    let o = c_string(output_path)?;
    check(unsafe { cipherbird_stego_embed(c.as_ptr(), payload.as_ptr(), payload.len(), o.as_ptr()) })
}

/// Recover a payload hidden by [`stego_embed`].
pub fn stego_extract(stego_path: &str) -> Result<Vec<u8>, Error> {
    let c = c_string(stego_path)?;
    unsafe { call_buf(|o| cipherbird_stego_extract(c.as_ptr(), o)) }
}

/// Forward-error-correct `data` under a [`FecScheme`] value.
pub fn fec_encode(data: &[u8], scheme: i32) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_fec_encode(data.as_ptr(), data.len(), scheme, o)) }
}

/// Reverse [`fec_encode`], recovering `original_length` bytes.
pub fn fec_decode(data: &[u8], scheme: i32, original_length: usize) -> Result<Vec<u8>, Error> {
    unsafe { call_buf(|o| cipherbird_fec_decode(data.as_ptr(), data.len(), scheme, original_length, o)) }
}

mod security;
pub use security::{BuiltinLayer, CascadeLayer, Ed25519Signature, FecScheme, HybridSignature,
                   KeyFileSource, KeySource, Layer, PassphraseKeySource, ProtectionLayer,
                   RawKeySource, Recipe, SecurityProfile, SignatureAlgorithm, SignatureScheme,
                   maximum_security, recipe, register_layer};
