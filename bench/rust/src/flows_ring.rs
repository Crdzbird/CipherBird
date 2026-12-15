//! ring as a stack for the workflows. It has no Argon2id and no ML-KEM, so
//! it has no password-file and no post-quantum row.
use crate::flows::{Es256, Stack};
use crate::ring_ops::{aead_key, open, seal_random};
use ring::aead::AES_256_GCM;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

pub const NOTE: &str = "signing keys are parsed objects, public keys are parsed on every verify (ring has no parsed form), the AES key is set per message; ring has no Argon2id and no ML-KEM";

/// The long-lived keys.
pub struct Ring {
    rng: SystemRandom,
    ed: Ed25519KeyPair,
    p256: EcdsaKeyPair,
}

impl Ring {
    /// A stack with fresh keys.
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let ed = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 pkcs8");
        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let p256 = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("p256 pkcs8");
        Ring {
            ed: Ed25519KeyPair::from_pkcs8(ed.as_ref()).expect("ed25519 key"),
            p256: EcdsaKeyPair::from_pkcs8(alg, p256.as_ref(), &rng).expect("p256 key"),
            rng,
        }
    }
}

impl Stack for Ring {
    fn seal(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        seal_random(&aead_key(&AES_256_GCM, key), &self.rng, msg)
    }

    fn open(&self, key: &[u8], sealed: &[u8]) -> Vec<u8> {
        open(&aead_key(&AES_256_GCM, key), sealed)
    }

    fn sha256(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        digest::digest(&digest::SHA256, msg)
    }

    fn sign(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        self.ed.sign(msg)
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&signature::ED25519, self.ed.public_key())
            .verify(msg, sig)
            .is_ok()
    }
}

impl Es256 for Ring {
    fn sign_p256(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        self.p256.sign(&self.rng, msg).expect("ring flow p256 sign")
    }

    fn verify_p256(&self, msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, self.p256.public_key())
            .verify(msg, sig)
            .is_ok()
    }
}
