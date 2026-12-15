//! The RustCrypto crates with dalek's curves as a stack for the workflows.
use crate::bench::rand32;
use crate::flows::{Es256, Kdf, Kem, Stack};
use crate::rustcrypto_sym;
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use ed25519_dalek::{Signer, Verifier};
use hmac::{Hmac, Mac};
use ml_kem::{Decapsulate, Encapsulate, Kem as _, MlKem768};
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const NOTE: &str = "RustCrypto crates, with Ed25519 and X25519 from dalek; keys are parsed objects, the AES key is set per message; the hybrid KEM is X25519 with a fresh key and ML-KEM-768, combined with HKDF-SHA256";

const NONCE: usize = 12;
const MLKEM_CT: usize = 1088;

/// The long-lived keys.
pub struct RustCrypto {
    ed: ed25519_dalek::SigningKey,
    ed_public: ed25519_dalek::VerifyingKey,
    p256: SigningKey,
    x25519: StaticSecret,
    x25519_public: PublicKey,
    dk: <MlKem768 as ml_kem::Kem>::DecapsulationKey,
    ek: <MlKem768 as ml_kem::Kem>::EncapsulationKey,
}

impl RustCrypto {
    /// A stack with fresh keys.
    pub fn new() -> Self {
        let ed = ed25519_dalek::SigningKey::from_bytes(&rand32());
        let x25519 = StaticSecret::from(rand32());
        let (dk, ek) = MlKem768::generate_keypair();
        RustCrypto {
            ed_public: ed.verifying_key(),
            ed,
            p256: SigningKey::from_slice(&rand32()).expect("p256 key"),
            x25519_public: PublicKey::from(&x25519),
            x25519,
            dk,
            ek,
        }
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 (RFC 5869) without salt and info over both secrets. One
/// output block needs one HMAC to extract and one to expand.
pub fn combine(mlkem: &[u8], x25519: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(&[0; 32], &[mlkem, x25519].concat());
    hmac_sha256(&prk, &[1])
}

impl Stack for RustCrypto {
    fn seal(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(key).expect("aes key");
        rustcrypto_sym::seal_random(&cipher, msg)
    }

    fn open(&self, key: &[u8], sealed: &[u8]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(key).expect("aes key");
        let (nonce, ct) = sealed.split_at(NONCE);
        let nonce = Nonce::<Aes256Gcm>::try_from(nonce).expect("nonce");
        cipher.decrypt(&nonce, ct).expect("RustCrypto flow open")
    }

    fn sha256(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        <[u8; 32]>::from(Sha256::digest(msg))
    }

    fn sign(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        self.ed.sign(msg).to_bytes()
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        ed25519_dalek::Signature::from_slice(sig)
            .is_ok_and(|sig| self.ed_public.verify(msg, &sig).is_ok())
    }
}

impl Kdf for RustCrypto {
    fn derive(&self, password: &[u8], salt: &[u8]) -> impl AsRef<[u8]> {
        rustcrypto_sym::argon2id(password, salt)
    }
}

impl Kem for RustCrypto {
    /// The ML-KEM-768 ciphertext followed by the fresh X25519 key.
    fn encaps(&self) -> (Vec<u8>, impl AsRef<[u8]>) {
        let fresh = StaticSecret::from(rand32());
        let x_secret = fresh.diffie_hellman(&self.x25519_public);
        let (kem_ct, kem_secret) = self.ek.encapsulate();
        let ct = [kem_ct.as_slice(), PublicKey::from(&fresh).as_bytes()].concat();
        (ct, combine(kem_secret.as_slice(), x_secret.as_bytes()))
    }

    fn decaps(&self, ct: &[u8]) -> impl AsRef<[u8]> {
        let (kem_ct, fresh) = ct.split_at(MLKEM_CT);
        let fresh = <[u8; 32]>::try_from(fresh).expect("x25519 key size");
        let x_secret = self.x25519.diffie_hellman(&PublicKey::from(fresh));
        let kem_secret = self.dk.decapsulate_slice(kem_ct).expect("ciphertext size");
        combine(kem_secret.as_slice(), x_secret.as_bytes())
    }
}

impl Es256 for RustCrypto {
    fn sign_p256(&self, msg: &[u8]) -> impl AsRef<[u8]> {
        let sig: Signature = p256::ecdsa::signature::Signer::sign(&self.p256, msg);
        <[u8; 64]>::from(sig.to_bytes())
    }

    fn verify_p256(&self, msg: &[u8], sig: &[u8]) -> bool {
        let key = self.p256.verifying_key();
        Signature::from_slice(sig)
            .is_ok_and(|sig| p256::ecdsa::signature::Verifier::verify(key, msg, &sig).is_ok())
    }
}
