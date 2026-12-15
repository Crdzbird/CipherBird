//! ring: SHA-2, HMAC, AEADs, Ed25519 and ECDSA P-256. Its X25519 is
//! ephemeral-only, so the fixed-key-pair x25519 row cannot be measured.
use crate::ringlike::ring_like;
use ring::signature::{self, Ed25519KeyPair, EcdsaKeyPair, KeyPair, UnparsedPublicKey};

ring_like!(ring);

pub const LIB: &str = "ring";
const NOTE: &str = "assembly from BoringSSL";
const KEY_NOTE: &str = "assembly from BoringSSL; the public key is parsed on every verify";

fn ed25519() -> Vec<Bench> {
    let rng = SystemRandom::new();
    let kp = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8").as_ref()).expect("ed25519 key");
    let pk = kp.public_key().as_ref().to_vec();
    let msg = rand_bytes(64);
    let sig = kp.sign(&msg).as_ref().to_vec();
    let m2 = msg.clone();
    vec![
        bench(LIB, "ed25519-keygen", 0, "assembly from BoringSSL; generate_pkcs8, the key pair as a PKCS#8 document", move || {
            Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519-keygen")
        }),
        bench(LIB, "ed25519-sign", 64, NOTE, move || kp.sign(&msg)),
        bench(LIB, "ed25519-verify", 64, KEY_NOTE, move || {
            UnparsedPublicKey::new(&signature::ED25519, &pk).verify(&m2, &sig).expect("ed25519-verify")
        }),
    ]
}

fn p256() -> Vec<Bench> {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("pkcs8");
    let kp = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).expect("p256 key");
    let pk = kp.public_key().as_ref().to_vec();
    let msg = rand_bytes(64);
    let sig = kp.sign(&rng, &msg).expect("p256 sign").as_ref().to_vec();
    let m2 = msg.clone();
    vec![
        bench(LIB, "p256-sign", 64, "assembly from BoringSSL; SHA-256 inside the call, hedged random nonces, raw r||s", move || {
            kp.sign(&rng, &msg).expect("p256-sign")
        }),
        bench(LIB, "p256-verify", 64, &format!("{KEY_NOTE}; SHA-256 inside the call, raw r||s"), move || {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &pk).verify(&m2, &sig).expect("p256-verify")
        }),
    ]
}

/// Every operation ring offers from the bench/README.md list.
pub fn benches() -> Vec<Bench> {
    let mut out = symmetric(LIB, NOTE, "the SystemRandom nonce draw, about 1.1 us on the measuring machine, dominates small messages");
    out.extend(ed25519());
    out.extend(p256());
    out
}
