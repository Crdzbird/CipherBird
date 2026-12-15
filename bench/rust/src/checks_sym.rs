//! Correctness of every hash, MAC, AEAD and KDF before anything is timed.
use crate::bench::rand_bytes;
use crate::{awslc_ops, ring_ops, rustcrypto_sym};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use blake2::{Blake2b, digest::consts::U32};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const BLAKE2B256_ABC: &str = "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319";
const BLAKE3_ABC: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hashes() {
    assert_eq!(hex(&cipherbird::sha256(b"abc").expect("sha256")), SHA256_ABC, "cipherbird sha256(abc)");
    assert_eq!(hex(&Sha256::digest(b"abc")), SHA256_ABC, "sha2 sha256(abc)");
    assert_eq!(hex(ring::digest::digest(&ring::digest::SHA256, b"abc").as_ref()), SHA256_ABC, "ring sha256(abc)");
    assert_eq!(hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"abc").as_ref()), SHA256_ABC, "aws-lc-rs sha256(abc)");
    assert_eq!(hex(&Blake2b::<U32>::digest(b"abc")), BLAKE2B256_ABC, "blake2 blake2b-256(abc)");
    assert_eq!(hex(blake3::hash(b"abc").as_bytes()), BLAKE3_ABC, "blake3(abc)");
    let (msg, key) = (rand_bytes(1000), rand_bytes(32));
    let s512 = Sha512::digest(&msg).to_vec();
    assert_eq!(s512, ring::digest::digest(&ring::digest::SHA512, &msg).as_ref(), "sha512 sha2 vs ring");
    assert_eq!(s512, aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, &msg).as_ref(), "sha512 sha2 vs aws-lc-rs");
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).expect("hmac key");
    m.update(&msg);
    let mac = m.finalize().into_bytes().to_vec();
    assert_eq!(mac, ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key), &msg).as_ref(), "hmac hmac vs ring");
    let aws_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &key);
    assert_eq!(mac, aws_lc_rs::hmac::sign(&aws_key, &msg).as_ref(), "hmac hmac vs aws-lc-rs");
    let salt = rand_bytes(16);
    let cb = cipherbird::argon2id_derive("pw", &salt, 32, 3, 65536 * 1024).expect("cipherbird argon2id");
    assert_eq!(cb, rustcrypto_sym::argon2id(b"pw", &salt), "argon2id cipherbird vs argon2 (t=3, m=64 MiB, p=1)");
}

fn rustcrypto_round_trip<A: Aead + aes_gcm::aead::AeadInOut + KeyInit>(name: &str, key: &[u8], pt: &[u8], foreign: Option<&[u8]>) {
    let cipher = A::new_from_slice(key).expect("key");
    let sealed = rustcrypto_sym::seal_random(&cipher, pt);
    let n = sealed.len() - pt.len() - 16;
    let back = cipher.decrypt(&Nonce::<A>::try_from(&sealed[..n]).expect("nonce"), &sealed[n..]).expect(name);
    assert_eq!(back, pt, "{name} round trip");
    if let Some(ct) = foreign {
        let back = cipher.decrypt(&Nonce::<A>::try_from(&ct[..n]).expect("nonce"), &ct[n..]).expect(name);
        assert_eq!(back, pt, "{name} opens cipherbird's output");
    }
}

fn aeads() {
    let (key, pt) = (rand_bytes(32), rand_bytes(1000));
    let x = cipherbird::xchacha20_encrypt(&pt, &key, b"").expect("cipherbird xchacha");
    assert_eq!(cipherbird::xchacha20_decrypt(&x, &key, b"").expect("cipherbird xchacha open"), pt, "cipherbird xchacha round trip");
    let g = cipherbird::aes256gcm_encrypt(&pt, &key, b"").expect("cipherbird aes256gcm");
    assert_eq!(cipherbird::aes256gcm_decrypt(&g, &key, b"").expect("cipherbird aes open"), pt, "cipherbird aes256gcm round trip");
    rustcrypto_round_trip::<XChaCha20Poly1305>("RustCrypto xchacha20poly1305", &key, &pt, Some(&x));
    rustcrypto_round_trip::<Aes256Gcm>("RustCrypto aes256gcm", &key, &pt, Some(&g));
    rustcrypto_round_trip::<ChaCha20Poly1305>("RustCrypto chacha20poly1305", &key, &pt, None);
    let rk = ring_ops::aead_key(&ring::aead::AES_256_GCM, &key);
    assert_eq!(ring_ops::open(&rk, &g), pt, "ring opens cipherbird's aes256gcm output");
    assert_eq!(ring_ops::open(&rk, &ring_ops::seal_random(&rk, &ring::rand::SystemRandom::new(), &pt)), pt, "ring aes256gcm round trip");
    let rc = ring_ops::aead_key(&ring::aead::CHACHA20_POLY1305, &key);
    assert_eq!(ring_ops::open(&rc, &ring_ops::seal_random(&rc, &ring::rand::SystemRandom::new(), &pt)), pt, "ring chacha round trip");
    let ak = awslc_ops::aead_key(&aws_lc_rs::aead::AES_256_GCM, &key);
    assert_eq!(awslc_ops::open(&ak, &g), pt, "aws-lc-rs opens cipherbird's aes256gcm output");
    assert_eq!(awslc_ops::open(&ak, &awslc_ops::seal_random(&ak, &aws_lc_rs::rand::SystemRandom::new(), &pt)), pt, "aws-lc-rs aes256gcm round trip");
    let ac = awslc_ops::aead_key(&aws_lc_rs::aead::CHACHA20_POLY1305, &key);
    assert_eq!(awslc_ops::open(&ac, &awslc_ops::seal_random(&ac, &aws_lc_rs::rand::SystemRandom::new(), &pt)), pt, "aws-lc-rs chacha round trip");
}

/// Panics unless every symmetric primitive computes correctly here.
pub fn run() {
    hashes();
    aeads();
}
