//! aws-lc-rs: the ring-compatible operations plus fixed-key X25519, ML-KEM-768
//! and ML-DSA-65.
use crate::ringlike::ring_like;
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey as PeerKey};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey};

ring_like!(aws_lc_rs);

pub const LIB: &str = "aws-lc-rs";
const NOTE: &str = "AWS-LC assembly";
const KEY_NOTE: &str = "AWS-LC assembly; the public key is parsed on every verify";

fn classical() -> Vec<Bench> {
    let rng = SystemRandom::new();
    let ed = Ed25519KeyPair::generate().expect("ed25519 key");
    let ed_pk = ed.public_key().as_ref().to_vec();
    let msg = rand_bytes(64);
    let ed_sig = ed.sign(&msg).as_ref().to_vec();
    let p = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).expect("p256 key");
    let p_pk = p.public_key().as_ref().to_vec();
    let p_sig = p.sign(&rng, &msg).expect("p256 sign").as_ref().to_vec();
    let a = PrivateKey::generate(&agreement::X25519).expect("x25519 key");
    let b = PrivateKey::generate(&agreement::X25519).expect("x25519 key").compute_public_key().expect("x25519 public");
    let b = b.as_ref().to_vec();
    let (m1, m2, m3, m4) = (msg.clone(), msg.clone(), msg.clone(), msg);
    vec![
        bench(LIB, "ed25519-keygen", 0, NOTE, || Ed25519KeyPair::generate().expect("ed25519-keygen")),
        bench(LIB, "ed25519-sign", 64, NOTE, move || ed.sign(&m1)),
        bench(LIB, "ed25519-verify", 64, KEY_NOTE, move || {
            UnparsedPublicKey::new(&signature::ED25519, &ed_pk).verify(&m2, &ed_sig).expect("ed25519-verify")
        }),
        bench(LIB, "x25519", 0, "AWS-LC assembly; the peer key is parsed on every call", move || {
            agreement::agree(&a, PeerKey::new(&agreement::X25519, &b), aws_lc_rs::error::Unspecified, |k| Ok(k[0])).expect("x25519")
        }),
        bench(LIB, "p256-sign", 64, "AWS-LC assembly; SHA-256 inside the call, randomized nonces, raw r||s", move || {
            p.sign(&rng, &m3).expect("p256-sign")
        }),
        bench(LIB, "p256-verify", 64, &format!("{KEY_NOTE}; SHA-256 inside the call, raw r||s"), move || {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &p_pk).verify(&m4, &p_sig).expect("p256-verify")
        }),
    ]
}

fn mlkem() -> Vec<Bench> {
    let dk = DecapsulationKey::generate(&ML_KEM_768).expect("ml-kem key");
    let ek = dk.encapsulation_key().expect("ml-kem public");
    let (ct, _) = ek.encapsulate().expect("ml-kem encapsulate");
    let ct = ct.as_ref().to_vec();
    vec![
        bench(LIB, "mlkem768-keygen", 0, "AWS-LC; the encoded public key is produced, as CipherBird returns it", || {
            let k = DecapsulationKey::generate(&ML_KEM_768).expect("mlkem768-keygen");
            k.encapsulation_key().expect("public").key_bytes().expect("encode").as_ref().to_vec()
        }),
        bench(LIB, "mlkem768-encaps", 0, NOTE, move || ek.encapsulate().expect("mlkem768-encaps")),
        bench(LIB, "mlkem768-decaps", 0, NOTE, move || dk.decapsulate(Ciphertext::from(ct.as_slice())).expect("mlkem768-decaps")),
    ]
}

fn mldsa() -> Vec<Bench> {
    let kp = PqdsaKeyPair::generate(&signature::ML_DSA_65_SIGNING).expect("ml-dsa key");
    let pk = kp.public_key().as_ref().to_vec();
    let msg = rand_bytes(64);
    let mut sig = vec![0u8; 3309];
    let n = kp.sign(&msg, &mut sig).expect("ml-dsa sign");
    sig.truncate(n);
    let m2 = msg.clone();
    vec![
        bench(LIB, "mldsa65-keygen", 0, NOTE, || PqdsaKeyPair::generate(&signature::ML_DSA_65_SIGNING).expect("mldsa65-keygen")),
        bench(LIB, "mldsa65-sign", 64, NOTE, move || {
            let mut s = vec![0u8; 3309];
            kp.sign(&msg, &mut s).expect("mldsa65-sign");
            s
        }),
        bench(LIB, "mldsa65-verify", 64, KEY_NOTE, move || {
            UnparsedPublicKey::new(&signature::ML_DSA_65, &pk).verify(&m2, &sig).expect("mldsa65-verify")
        }),
    ]
}

/// Every operation aws-lc-rs offers from the bench/README.md list.
pub fn benches() -> Vec<Bench> {
    let mut out = symmetric(LIB, NOTE, "the SystemRandom nonce draw, about 2.4 us on the measuring machine, dominates small messages");
    out.extend(classical());
    out.extend(mlkem());
    out.extend(mldsa());
    out
}
