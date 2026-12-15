//! dalek Ed25519 and X25519, RustCrypto P-256 and secp256k1.
use crate::bench::*;
use ed25519_dalek::{Signer, Verifier};

const KEY_NOTE: &str = "pure Rust; keys are parsed objects built outside the loop";

fn ed25519() -> Vec<Bench> {
    let sk = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let vk = sk.verifying_key();
    let msg = rand_bytes(64);
    let sig = sk.sign(&msg);
    let m2 = msg.clone();
    vec![
        bench("dalek/ed25519-dalek", "ed25519-keygen", 0, "pure Rust; a random seed and its public key", || {
            ed25519_dalek::SigningKey::from_bytes(&rand32()).verifying_key()
        }),
        bench("dalek/ed25519-dalek", "ed25519-sign", 64, KEY_NOTE, move || sk.sign(&msg)),
        bench("dalek/ed25519-dalek", "ed25519-verify", 64, KEY_NOTE, move || vk.verify(&m2, &sig).expect("ed25519-verify")),
    ]
}

fn x25519() -> Bench {
    let a = x25519_dalek::StaticSecret::from(rand32());
    let b = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(rand32()));
    bench("dalek/x25519-dalek", "x25519", 0, KEY_NOTE, move || *a.diffie_hellman(&b).as_bytes())
}

fn p256() -> Vec<Bench> {
    let sk = p256::ecdsa::SigningKey::from_slice(&rand32()).expect("p256 key");
    let vk = *sk.verifying_key();
    let msg = rand_bytes(64);
    let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&sk, &msg);
    let m2 = msg.clone();
    let note = format!("{KEY_NOTE}; SHA-256 inside the call, RFC 6979 nonces, raw r||s");
    vec![
        bench("RustCrypto/p256", "p256-sign", 64, &note, move || -> p256::ecdsa::Signature {
            p256::ecdsa::signature::Signer::sign(&sk, &msg)
        }),
        bench("RustCrypto/p256", "p256-verify", 64, &note, move || {
            p256::ecdsa::signature::Verifier::verify(&vk, &m2, &sig).expect("p256-verify")
        }),
    ]
}

fn k256() -> Bench {
    let sk = k256::ecdsa::SigningKey::from_slice(&rand32()).expect("k256 key");
    let digest = rand32();
    bench("RustCrypto/k256", "secp256k1-sign", 32, &format!("{KEY_NOTE}; sign_prehash_recoverable, RFC 6979 nonces"), move || {
        sk.sign_prehash_recoverable(&digest)
    })
}

/// The classical signature and key-exchange operations of dalek and RustCrypto.
pub fn benches() -> Vec<Bench> {
    let mut out = ed25519();
    out.push(x25519());
    out.extend(p256());
    out.push(k256());
    out
}
