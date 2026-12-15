//! CipherBird's Rust binding as a stack for the workflows. The binding does
//! not wrap P-256, so it has no token row.
use crate::bench::*;
use crate::flows::{Kdf, Kem, Stack};

pub const NOTE: &str = "Rust binding over FFI; every result is a fresh Vec copied out of the engine's buffer; keys cross as bytes and are parsed on every call; the hybrid KEM is CipherBird's own X25519 and ML-KEM-768 with HKDF-SHA256; the binding does not wrap P-256";

/// The public and secret keys, as the binding takes them.
pub struct CipherBird {
    ed: (Vec<u8>, Vec<u8>),
    kem: (Vec<u8>, Vec<u8>),
}

impl CipherBird {
    /// A stack with fresh keys.
    pub fn new() -> Self {
        CipherBird {
            ed: cipherbird::ed25519_keygen(),
            kem: cipherbird::hybrid_kem_keygen(),
        }
    }
}

impl Stack for CipherBird {
    fn seal(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        cipherbird::aes256gcm_encrypt(msg, key, b"").expect("cipherbird flow seal")
    }

    fn open(&self, key: &[u8], sealed: &[u8]) -> Vec<u8> {
        cipherbird::aes256gcm_decrypt(sealed, key, b"").expect("cipherbird flow open")
    }

    fn sha256(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        cipherbird::sha256(msg).expect("cipherbird flow sha256")
    }

    fn sign(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        cipherbird::ed25519_sign(msg, &self.ed.1).expect("cipherbird flow sign")
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        cipherbird::ed25519_verify(msg, sig, &self.ed.0)
    }
}

impl Kdf for CipherBird {
    fn derive(&self, password: &[u8], salt: &[u8]) -> impl AsRef<[u8]> {
        let memory = ARGON_MEM_KIB as usize * 1024;
        cipherbird::argon2id_derive_bytes(password, salt, ARGON_KEY_LEN, ARGON_TIME.into(), memory)
            .expect("cipherbird flow argon2id")
    }
}

impl Kem for CipherBird {
    fn encaps(&self) -> (Vec<u8>, impl AsRef<[u8]>) {
        cipherbird::hybrid_kem_encapsulate(&self.kem.0).expect("cipherbird flow encapsulate")
    }

    fn decaps(&self, ct: &[u8]) -> impl AsRef<[u8]> {
        cipherbird::hybrid_kem_decapsulate(ct, &self.kem.1).expect("cipherbird flow decapsulate")
    }
}
