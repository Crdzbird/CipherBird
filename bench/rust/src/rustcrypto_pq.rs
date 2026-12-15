//! RustCrypto ML-KEM-768 and ML-DSA-65.
use crate::bench::*;
use ml_dsa::{Keypair, MlDsa65, SigningKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768};

const NOTE: &str = "pure Rust; keys are parsed objects built outside the loop";

fn mlkem() -> Vec<Bench> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, _) = ek.encapsulate();
    vec![
        bench("RustCrypto/ml-kem", "mlkem768-keygen", 0, "pure Rust; the encoded public key is produced, as CipherBird returns it", || {
            let (_, ek) = MlKem768::generate_keypair();
            ek.to_bytes()
        }),
        bench("RustCrypto/ml-kem", "mlkem768-encaps", 0, NOTE, move || ek.encapsulate()),
        bench("RustCrypto/ml-kem", "mlkem768-decaps", 0, NOTE, move || dk.decapsulate(&ct)),
    ]
}

fn mldsa() -> Vec<Bench> {
    let sk = SigningKey::<MlDsa65>::from_seed(&rand32().into());
    let vk = sk.verifying_key();
    let msg = rand_bytes(64);
    let sig = sk.expanded_key().sign_randomized(&msg, b"", &mut getrandom::SysRng).expect("ml-dsa sign");
    let m2 = msg.clone();
    vec![
        bench("RustCrypto/ml-dsa", "mldsa65-keygen", 0, "pure Rust; from a random seed, the encoded public key is produced", || {
            SigningKey::<MlDsa65>::from_seed(&rand32().into()).verifying_key().encode()
        }),
        bench("RustCrypto/ml-dsa", "mldsa65-sign", 64, &format!("{NOTE}; hedged (randomized) signing"), move || {
            sk.expanded_key().sign_randomized(&msg, b"", &mut getrandom::SysRng).expect("mldsa65-sign")
        }),
        bench("RustCrypto/ml-dsa", "mldsa65-verify", 64, NOTE, move || assert!(vk.verify_with_context(&m2, b"", &sig))),
    ]
}

/// The post-quantum operations of the RustCrypto crates.
pub fn benches() -> Vec<Bench> {
    let mut out = mlkem();
    out.extend(mldsa());
    out
}
