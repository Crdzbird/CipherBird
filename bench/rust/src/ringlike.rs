//! The symmetric operations ring and aws-lc-rs share one API for: SHA-2,
//! HMAC and AEAD sealing with a random nonce. `ring_like!` builds them for
//! either crate so both are measured with the same code.

/// Defines `seal_random`, `open`, `aead_key` and `symmetric(lib, note, rng_note)`
/// for a crate with ring's API.
macro_rules! ring_like {
    ($c:ident) => {
        use crate::bench::*;
        use $c::aead::{Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
        use $c::rand::{SecureRandom, SystemRandom};
        use $c::{digest, hmac};

        /// Seals with a fresh random nonce into one Vec: nonce||ciphertext||tag.
        pub fn seal_random(key: &LessSafeKey, rng: &SystemRandom, pt: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(NONCE_LEN + pt.len() + 16);
            out.resize(NONCE_LEN, 0);
            rng.fill(&mut out).expect("nonce");
            out.extend_from_slice(pt);
            let nonce = Nonce::try_assume_unique_for_key(&out[..NONCE_LEN]).expect("nonce");
            let tag = key.seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[NONCE_LEN..]).expect("seal");
            out.extend_from_slice(tag.as_ref());
            out
        }

        /// Opens nonce||ciphertext||tag into a fresh Vec holding the plaintext.
        pub fn open(key: &LessSafeKey, sealed: &[u8]) -> Vec<u8> {
            let nonce = Nonce::try_assume_unique_for_key(&sealed[..NONCE_LEN]).expect("nonce");
            let mut buf = sealed[NONCE_LEN..].to_vec();
            let n = key.open_in_place(nonce, Aad::empty(), &mut buf).expect("open").len();
            buf.truncate(n);
            buf
        }

        /// A key for one of the crate's AEAD algorithms.
        pub fn aead_key(alg: &'static $c::aead::Algorithm, key: &[u8]) -> LessSafeKey {
            LessSafeKey::new(UnboundKey::new(alg, key).expect("aead key"))
        }

        fn hashes(lib: &'static str, op: &'static str, sizes: &[usize], note: &str, alg: &'static digest::Algorithm) -> Vec<Bench> {
            sizes
                .iter()
                .map(|&size| {
                    let msg = rand_bytes(size);
                    bench(lib, op, size, note, move || digest::digest(alg, &msg))
                })
                .collect()
        }

        fn seals(lib: &'static str, op: &'static str, note: &str, alg: &'static $c::aead::Algorithm) -> Vec<Bench> {
            AEAD_SIZES
                .iter()
                .map(|&size| {
                    let key = aead_key(alg, &rand_bytes(32));
                    let rng = SystemRandom::new();
                    let pt = rand_bytes(size);
                    bench(lib, op, size, note, move || seal_random(&key, &rng, &pt))
                })
                .collect()
        }

        /// The hash, HMAC and AEAD operations of the crate.
        pub fn symmetric(lib: &'static str, note: &str, rng_note: &str) -> Vec<Bench> {
            let mut out = hashes(lib, "sha256", &SHA256_SIZES, note, &digest::SHA256);
            out.extend(hashes(lib, "sha512", &HASH_SIZES, note, &digest::SHA512));
            let (key, msg) = (rand_bytes(32), rand_bytes(1024));
            out.push(bench(lib, "hmac-sha256", 1024, &format!("{note}; a new key per message, as a one-shot call"), move || {
                hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), &msg)
            }));
            let seal_note = format!("{note}; a random nonce is drawn per call and nonce||ciphertext||tag built in one Vec; {rng_note}");
            out.extend(seals(lib, "chacha20poly1305-ietf", &seal_note, &$c::aead::CHACHA20_POLY1305));
            out.extend(seals(lib, "aes256gcm", &seal_note, &$c::aead::AES_256_GCM));
            let key = aead_key(&$c::aead::AES_256_GCM, &rand_bytes(32));
            let sealed = seal_random(&key, &SystemRandom::new(), &rand_bytes(MIB));
            out.push(bench(lib, "aes256gcm-open", MIB, &format!("{note}; input is nonce||ciphertext||tag, copied then opened in place"), move || {
                open(&key, &sealed)
            }));
            out
        }
    };
}

pub(crate) use ring_like;
