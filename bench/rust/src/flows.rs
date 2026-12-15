//! The flow-* operations of bench/README.md, written once over the traits
//! below, so every library does the same work in the same order. A library
//! implements the traits for the parts it has.
use std::hint::black_box;

pub const THREADS: u64 = 8;
pub const LEAVES: usize = 1024;
pub const LEAF: usize = 64;
pub const CHUNK: usize = 64 << 10;

/// AES-256-GCM, SHA-256 and Ed25519. Every result is a fresh value, the AEAD
/// key is set on every call and a failed operation panics.
pub trait Stack: Send + Sync + 'static {
    /// Encrypts under a fresh random nonce.
    fn seal(&self, key: &[u8], msg: &[u8]) -> Vec<u8>;
    /// Verifies and decrypts what `seal` returned.
    fn open(&self, key: &[u8], sealed: &[u8]) -> Vec<u8>;
    /// The SHA-256 digest.
    fn sha256(&self, msg: &[u8]) -> impl AsRef<[u8]>;
    /// An Ed25519 signature.
    fn sign(&self, msg: &[u8]) -> impl AsRef<[u8]>;
    /// Whether the Ed25519 signature is valid.
    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool;
}

/// Argon2id with the parameters of the `argon2id` row.
pub trait Kdf: Stack {
    /// Derives 32 bytes.
    fn derive(&self, password: &[u8], salt: &[u8]) -> impl AsRef<[u8]>;
}

/// A hybrid KEM of X25519 and ML-KEM-768.
pub trait Kem: Stack {
    /// A ciphertext for the stack's own key, and the 32-byte shared key.
    fn encaps(&self) -> (Vec<u8>, impl AsRef<[u8]>);
    /// The shared key of a ciphertext.
    fn decaps(&self, ct: &[u8]) -> impl AsRef<[u8]>;
}

/// ECDSA P-256 with SHA-256.
pub trait Es256: Stack {
    /// Signs the message, hashing it first.
    fn sign_p256(&self, msg: &[u8]) -> impl AsRef<[u8]>;
    /// Whether the signature is valid.
    fn verify_p256(&self, msg: &[u8], sig: &[u8]) -> bool;
}

/// Derives a key and encrypts the file; derives the key again and decrypts.
pub fn password_file<S: Kdf>(s: &S, password: &[u8], salt: &[u8], file: &[u8]) -> Vec<u8> {
    let sealed = s.seal(s.derive(password, salt).as_ref(), file);
    let back = s.open(s.derive(password, salt).as_ref(), &sealed);
    assert_eq!(back.len(), file.len(), "flow-password-file");
    back
}

/// Encrypts and signs a message; verifies and decrypts it.
pub fn signed_message<S: Stack>(s: &S, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let sealed = s.seal(key, msg);
    let sig = s.sign(&sealed);
    assert!(s.verify(&sealed, sig.as_ref()), "flow-signed-message");
    let back = s.open(key, &sealed);
    assert_eq!(back.len(), msg.len(), "flow-signed-message opens");
    back
}

/// The signed message under a fresh key from the hybrid KEM.
pub fn pq_message<S: Kem>(s: &S, msg: &[u8]) -> Vec<u8> {
    let (ct, key) = s.encaps();
    let sealed = s.seal(key.as_ref(), msg);
    let sig = s.sign(&sealed);
    assert!(s.verify(&sealed, sig.as_ref()), "flow-pq-message");
    let back = s.open(s.decaps(&ct).as_ref(), &sealed);
    assert_eq!(back.len(), msg.len(), "flow-pq-message opens");
    back
}

/// Signs a token with ECDSA P-256 and verifies it.
pub fn token_es256<S: Es256>(s: &S, token: &[u8]) {
    let sig = s.sign_p256(token);
    assert!(s.verify_p256(token, sig.as_ref()), "flow-token-es256");
}

/// Encrypts in chunks, hashes and signs the archive; checks it and restores.
pub fn encrypted_backup<S: Stack>(s: &S, key: &[u8], data: &[u8]) -> Vec<u8> {
    let chunks = data.len() / CHUNK;
    let mut archive = Vec::with_capacity(data.len() + chunks * 64);
    for chunk in data.chunks_exact(CHUNK) {
        archive.extend_from_slice(&s.seal(key, chunk));
    }
    let digest = s.sha256(&archive);
    let sig = s.sign(digest.as_ref());
    let valid = s.verify(s.sha256(&archive).as_ref(), sig.as_ref());
    assert!(valid, "flow-encrypted-backup");
    let mut restored = Vec::with_capacity(data.len());
    for sealed in archive.chunks_exact(archive.len() / chunks) {
        restored.extend_from_slice(&s.open(key, sealed));
    }
    assert_eq!(restored.len(), data.len(), "flow-encrypted-backup restores");
    restored
}

/// The root of the binary SHA-256 tree over the leaves.
pub fn merkle_root<S: Stack>(s: &S, leaves: &[u8]) -> Vec<u8> {
    let mut level = hash_each(s, leaves, LEAF);
    while level.len() > 32 {
        level = hash_each(s, &level, 64);
    }
    level
}

fn hash_each<S: Stack>(s: &S, data: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / size * 32);
    for part in data.chunks_exact(size) {
        out.extend_from_slice(s.sha256(part).as_ref());
    }
    out
}

/// One API request: decrypts it, hashes it, encrypts and signs the answer.
fn request<S: Stack>(s: &S, key: &[u8], sealed: &[u8]) -> u8 {
    let body = s.open(key, sealed);
    let digest = s.sha256(&body);
    let answer = s.seal(key, &body);
    let sig = s.sign(&answer);
    digest.as_ref()[0] ^ sig.as_ref()[0]
}

/// Shares `n` requests between `THREADS` threads.
pub fn parallel_api<S: Stack>(s: &S, key: &[u8], sealed: &[u8], n: u64) {
    std::thread::scope(|scope| {
        for t in 0..THREADS {
            let mine = n / THREADS + u64::from(t < n % THREADS);
            scope.spawn(move || {
                for _ in 0..mine {
                    black_box(request(s, key, sealed));
                }
            });
        }
    });
}
