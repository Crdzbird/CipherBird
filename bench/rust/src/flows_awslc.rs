//! aws-lc-rs as a stack for the workflows, with Argon2id from the argon2
//! crate because aws-lc-rs has none.
use crate::awslc_ops::{aead_key, open, seal_random};
use crate::flows::{Es256, Kdf, Kem, Stack};
use crate::rustcrypto_sym;
use aws_lc_rs::aead::AES_256_GCM;
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, ParsedPublicKey};
use aws_lc_rs::{digest, hkdf};

pub const NOTE: &str = "aws-lc-rs, with Argon2id from the RustCrypto argon2 crate; keys are parsed objects, the AES key is set per message; the hybrid KEM is X25519 with a fresh key and ML-KEM-768, combined with HKDF-SHA256";

const MLKEM_CT: usize = 1088;

/// The long-lived keys.
pub struct AwsLc {
    rng: SystemRandom,
    ed: Ed25519KeyPair,
    ed_public: ParsedPublicKey,
    p256: EcdsaKeyPair,
    p256_public: ParsedPublicKey,
    x25519: PrivateKey,
    x25519_public: Vec<u8>,
    dk: DecapsulationKey,
    ek: EncapsulationKey,
}

impl AwsLc {
    /// A stack with fresh keys.
    pub fn new() -> Self {
        let ed = Ed25519KeyPair::generate().expect("ed25519 key");
        let p256 = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
        let p256 = p256.expect("p256 key");
        let x25519 = PrivateKey::generate(&X25519).expect("x25519 key");
        let x25519_public = x25519.compute_public_key().expect("x25519 public");
        let dk = DecapsulationKey::generate(&ML_KEM_768).expect("ml-kem key");
        AwsLc {
            rng: SystemRandom::new(),
            ed_public: parsed(&signature::ED25519, ed.public_key().as_ref()),
            ed,
            p256_public: parsed(
                &signature::ECDSA_P256_SHA256_FIXED,
                p256.public_key().as_ref(),
            ),
            p256,
            x25519_public: x25519_public.as_ref().to_vec(),
            x25519,
            ek: dk.encapsulation_key().expect("ml-kem public"),
            dk,
        }
    }
}

fn parsed(alg: &'static dyn signature::VerificationAlgorithm, key: &[u8]) -> ParsedPublicKey {
    ParsedPublicKey::new(alg, key).expect("public key")
}

/// HKDF-SHA256 without salt and info over both secrets.
pub fn combine(mlkem: &[u8], x25519: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(&[mlkem, x25519].concat())
        .expand(&[], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key))
        .expect("aws-lc-rs flow hkdf");
    key
}

/// X25519 with `peer`, and the hybrid key from both secrets.
fn agree(secret: &PrivateKey, peer: &[u8], mlkem: &[u8]) -> [u8; 32] {
    let peer = UnparsedPublicKey::new(&X25519, peer);
    agreement::agree(secret, peer, Unspecified, |x| Ok(combine(mlkem, x)))
        .expect("aws-lc-rs flow x25519")
}

impl Stack for AwsLc {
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
        self.ed_public.verify_sig(msg, sig).is_ok()
    }
}

impl Kdf for AwsLc {
    fn derive(&self, password: &[u8], salt: &[u8]) -> impl AsRef<[u8]> {
        rustcrypto_sym::argon2id(password, salt)
    }
}

impl Kem for AwsLc {
    /// The ML-KEM-768 ciphertext followed by the fresh X25519 key.
    fn encaps(&self) -> (Vec<u8>, impl AsRef<[u8]>) {
        let fresh = PrivateKey::generate(&X25519).expect("x25519 key");
        let fresh_public = fresh.compute_public_key().expect("x25519 public");
        let (kem_ct, kem_secret) = self.ek.encapsulate().expect("aws-lc-rs flow encapsulate");
        let key = agree(&fresh, &self.x25519_public, kem_secret.as_ref());
        ([kem_ct.as_ref(), fresh_public.as_ref()].concat(), key)
    }

    fn decaps(&self, ct: &[u8]) -> impl AsRef<[u8]> {
        let (kem_ct, fresh) = ct.split_at(MLKEM_CT);
        let kem_secret = self.dk.decapsulate(Ciphertext::from(kem_ct));
        let kem_secret = kem_secret.expect("aws-lc-rs flow decapsulate");
        agree(&self.x25519, fresh, kem_secret.as_ref())
    }
}

impl Es256 for AwsLc {
    fn sign_p256(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        self.p256
            .sign(&self.rng, msg)
            .expect("aws-lc-rs flow p256 sign")
    }

    fn verify_p256(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.p256_public.verify_sig(msg, sig).is_ok()
    }
}
