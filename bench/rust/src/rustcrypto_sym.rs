//! RustCrypto hashes, MAC, AEADs and Argon2id, plus the blake3 crate.
use crate::bench::*;
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, AeadInOut, Generate, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use blake2::{Blake2b, digest::consts::U32};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

const SHA_NOTE: &str = "ARMv8 SHA-2 instructions, selected at run time";
const AEAD_NOTE: &str = "ChaCha20 with NEON intrinsics, Poly1305 in portable Rust; a random nonce is drawn per call and nonce||ciphertext||tag built in one Vec, as CipherBird's binding returns";

fn hashes(lib: &'static str, op: &'static str, sizes: &[usize], notes: &str, f: fn(&[u8]) -> u8) -> Vec<Bench> {
    sizes
        .iter()
        .map(|&size| {
            let msg = rand_bytes(size);
            bench(lib, op, size, notes, move || f(&msg))
        })
        .collect()
}

/// Seals with a fresh random nonce into one Vec: nonce||ciphertext||tag.
pub fn seal_random<A: AeadInOut>(cipher: &A, pt: &[u8]) -> Vec<u8> {
    let nonce = Nonce::<A>::generate();
    let n = nonce.len();
    let mut out = Vec::with_capacity(n + pt.len() + 16);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(pt);
    let tag = cipher.encrypt_inout_detached(&nonce, b"", (&mut out[n..]).into()).expect("encrypt");
    out.extend_from_slice(&tag);
    out
}

fn aeads<A: AeadInOut + KeyInit + 'static>(lib: &'static str, op: &'static str, notes: &str) -> Vec<Bench> {
    AEAD_SIZES
        .iter()
        .map(|&size| {
            let cipher = A::new_from_slice(&rand_bytes(32)).expect("key");
            let pt = rand_bytes(size);
            bench(lib, op, size, notes, move || seal_random(&cipher, &pt))
        })
        .collect()
}

fn aes_open() -> Bench {
    let cipher = Aes256Gcm::new_from_slice(&rand_bytes(32)).expect("key");
    let ct = seal_random(&cipher, &rand_bytes(MIB));
    let n = Nonce::<Aes256Gcm>::default().len();
    bench("RustCrypto/aes-gcm", "aes256gcm-open", MIB, "hardware AES and PMULL, selected at run time; input is nonce||ciphertext||tag", move || {
        cipher.decrypt(&Nonce::<Aes256Gcm>::try_from(&ct[..n]).expect("nonce"), &ct[n..]).expect("aes256gcm-open")
    })
}

/// Argon2id with the argon2 crate at t=3, m=64 MiB, p=1.
pub fn argon2id(pw: &[u8], salt: &[u8]) -> [u8; ARGON_KEY_LEN] {
    let params = Params::new(ARGON_MEM_KIB, ARGON_TIME, 1, Some(ARGON_KEY_LEN)).expect("argon2 params");
    let mut out = [0u8; ARGON_KEY_LEN];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(pw, salt, &mut out).expect("argon2id");
    out
}

/// Every symmetric operation of the RustCrypto crates and the blake3 crate.
pub fn benches() -> Vec<Bench> {
    let mut out = hashes("RustCrypto/sha2", "sha256", &SHA256_SIZES, SHA_NOTE, |m| Sha256::digest(m)[0]);
    out.extend(hashes("RustCrypto/sha2", "sha512", &HASH_SIZES, SHA_NOTE, |m| Sha512::digest(m)[0]));
    out.extend(hashes("RustCrypto/blake2", "blake2b-256", &HASH_SIZES, "pure Rust", |m| Blake2b::<U32>::digest(m)[0]));
    out.extend(hashes("blake3", "blake3-256", &HASH_SIZES, "NEON C intrinsics, single-threaded", |m| blake3::hash(m).as_bytes()[0]));
    let key = rand_bytes(32);
    let msg = rand_bytes(1024);
    out.push(bench("RustCrypto/hmac", "hmac-sha256", 1024, &format!("{SHA_NOTE}; a new Hmac per message, as a one-shot call"), move || {
        let mut m = <Hmac<Sha256>>::new_from_slice(&key).expect("hmac key");
        m.update(&msg);
        m.finalize().into_bytes()[0]
    }));
    out.extend(aeads::<ChaCha20Poly1305>("RustCrypto/chacha20poly1305", "chacha20poly1305-ietf", AEAD_NOTE));
    out.extend(aeads::<XChaCha20Poly1305>("RustCrypto/chacha20poly1305", "xchacha20poly1305", AEAD_NOTE));
    out.extend(aeads::<Aes256Gcm>("RustCrypto/aes-gcm", "aes256gcm", "hardware AES and PMULL, selected at run time; a random nonce is drawn per call and nonce||ciphertext||tag built in one Vec"));
    out.push(aes_open());
    let salt = rand_bytes(16);
    out.push(bench("RustCrypto/argon2", "argon2id", ARGON_KEY_LEN, "pure Rust", move || argon2id(ARGON_PASSWORD.as_bytes(), &salt)));
    out
}
