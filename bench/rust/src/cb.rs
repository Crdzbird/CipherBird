//! CipherBird through the Rust binding: only what the binding wraps.
use crate::bench::*;

pub const LIB: &str = "cipherbird";

const NOTE: &str = "Rust binding over FFI; every call returns a fresh Vec copied out of the engine's buffer";
const AEAD_NOTE: &str = "Rust binding over FFI; every call returns a fresh Vec copied out of the engine's buffer; the engine draws a random nonce per call (libsodium randombytes_buf, about 1.5 us per call on the measuring machine, which dominates small messages) and returns nonce||ciphertext||tag";
const SHA2: &str = "Rust binding over FFI; every call returns a fresh Vec copied out of the engine's buffer; OpenSSL's SHA-256 with the CPU's SHA instructions";
const PORTABLE: &str = "Rust binding over FFI; every call returns a fresh Vec copied out of the engine's buffer; libsodium's portable C on arm64";
const KEY_NOTE: &str = "Rust binding over FFI; every call returns a fresh Vec copied out of the engine's buffer; keys cross as bytes and are parsed on every call";

/// A binding call of the shape `encrypt(plaintext, key, aad)`.
type Encrypt = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, cipherbird::Error>;

fn aead(op: &'static str, notes: &str, encrypt: Encrypt) -> Vec<Bench> {
    let key = rand_bytes(32);
    AEAD_SIZES
        .iter()
        .map(|&size| {
            let (key, pt) = (key.clone(), rand_bytes(size));
            bench(LIB, op, size, notes, move || encrypt(&pt, &key, b"").expect(op))
        })
        .collect()
}

fn ed25519() -> Vec<Bench> {
    let (pk, sk) = cipherbird::ed25519_keygen();
    let msg = rand_bytes(64);
    let sig = cipherbird::ed25519_sign(&msg, &sk).expect("ed25519 sign");
    let m2 = msg.clone();
    vec![
        bench(LIB, "ed25519-keygen", 0, NOTE, cipherbird::ed25519_keygen),
        bench(LIB, "ed25519-sign", 64, KEY_NOTE, move || cipherbird::ed25519_sign(&msg, &sk).expect("ed25519-sign")),
        bench(LIB, "ed25519-verify", 64, KEY_NOTE, move || assert!(cipherbird::ed25519_verify(&m2, &sig, &pk))),
    ]
}

/// Every operation the Rust binding exposes from the bench/README.md list.
pub fn benches() -> Vec<Bench> {
    let mut out: Vec<Bench> = SHA256_SIZES
        .iter()
        .map(|&size| {
            let msg = rand_bytes(size);
            bench(LIB, "sha256", size, SHA2, move || cipherbird::sha256(&msg).expect("sha256"))
        })
        .collect();
    out.extend(aead("xchacha20poly1305", &format!("{AEAD_NOTE}; ChaCha20 in libsodium's portable C on arm64"), cipherbird::xchacha20_encrypt));
    out.extend(aead("aes256gcm", &format!("{AEAD_NOTE}; ARMv8 AES instructions (libsodium)"), cipherbird::aes256gcm_encrypt));
    let key = rand_bytes(32);
    let ct = cipherbird::aes256gcm_encrypt(&rand_bytes(MIB), &key, b"").expect("aes256gcm");
    out.push(bench(LIB, "aes256gcm-open", MIB, &format!("{NOTE}; ARMv8 AES instructions (libsodium); input is nonce||ciphertext||tag"), move || {
        cipherbird::aes256gcm_decrypt(&ct, &key, b"").expect("aes256gcm-open")
    }));
    out.extend(ed25519());
    let (hpk, hsk) = cipherbird::hybrid_kem_keygen();
    out.push(bench(LIB, "hybrid-kem-x25519-mlkem768", 0, &format!("{KEY_NOTE}; CipherBird's own HKDF-SHA256 combiner, not X-Wing"), move || {
        let (ct, _) = cipherbird::hybrid_kem_encapsulate(&hpk).expect("hybrid encapsulate");
        cipherbird::hybrid_kem_decapsulate(&ct, &hsk).expect("hybrid decapsulate")
    }));
    let salt = rand_bytes(16);
    out.push(bench(LIB, "argon2id", ARGON_KEY_LEN, PORTABLE, move || {
        cipherbird::argon2id_derive(ARGON_PASSWORD, &salt, ARGON_KEY_LEN, ARGON_TIME as u64, ARGON_MEM_KIB as usize * 1024)
            .expect("argon2id")
    }));
    out
}
