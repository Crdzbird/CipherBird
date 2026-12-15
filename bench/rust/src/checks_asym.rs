//! Correctness of every signature, key exchange and KEM before anything is timed.
use crate::bench::{rand_bytes, rand32};
use aws_lc_rs::signature::{self as aws_sig, KeyPair as _};
use ed25519_dalek::{Signer, Verifier};
use ring::signature::KeyPair as _;
use ml_dsa::{Keypair, MlDsa65, SigningKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768};

fn ed25519() {
    let msg = rand_bytes(64);
    let (pk, sk) = cipherbird::ed25519_keygen();
    let sig = cipherbird::ed25519_sign(&msg, &sk).expect("cipherbird ed25519 sign");
    assert!(cipherbird::ed25519_verify(&msg, &sig, &pk), "cipherbird ed25519 verify");
    assert!(!cipherbird::ed25519_verify(&rand_bytes(64), &sig, &pk), "cipherbird ed25519 rejects another message");
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pk.as_slice().try_into().expect("32 bytes")).expect("dalek key");
    let dsig = ed25519_dalek::Signature::from_slice(&sig).expect("dalek signature");
    vk.verify(&msg, &dsig).expect("ed25519-dalek verifies cipherbird's signature");
    let dk = ed25519_dalek::SigningKey::from_bytes(&rand32());
    dk.verifying_key().verify(&msg, &dk.sign(&msg)).expect("ed25519-dalek round trip");
    let rk = ring::signature::Ed25519KeyPair::from_seed_unchecked(&rand32()).expect("ring key");
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, rk.public_key().as_ref())
        .verify(&msg, rk.sign(&msg).as_ref())
        .expect("ring ed25519 round trip");
    let ak = aws_sig::Ed25519KeyPair::generate().expect("aws-lc-rs key");
    aws_sig::UnparsedPublicKey::new(&aws_sig::ED25519, ak.public_key().as_ref()).verify(&msg, ak.sign(&msg).as_ref()).expect("aws-lc-rs ed25519 round trip");
}

fn x25519() {
    let (a, b) = (rand32(), rand32());
    let sa = x25519_dalek::StaticSecret::from(a);
    let pb = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(b));
    let pa = x25519_dalek::PublicKey::from(&sa);
    let ab = sa.diffie_hellman(&pb).to_bytes();
    assert_eq!(ab, x25519_dalek::StaticSecret::from(b).diffie_hellman(&pa).to_bytes(), "x25519-dalek both sides");
    let aws = aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, &a).expect("aws-lc-rs key");
    let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::X25519, pb.as_bytes());
    let s = aws_lc_rs::agreement::agree(&aws, peer, (), |k| Ok(k.to_vec())).expect("aws-lc-rs x25519");
    assert_eq!(s, ab, "x25519 aws-lc-rs vs x25519-dalek");
}

fn ecdsa() {
    let msg = rand_bytes(64);
    let sk = p256::ecdsa::SigningKey::from_slice(&rand32()).expect("p256 key");
    let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&sk, &msg);
    p256::ecdsa::signature::Verifier::verify(sk.verifying_key(), &msg, &sig).expect("p256 round trip");
    let pk = sk.verifying_key().to_sec1_point(false);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, pk.as_bytes())
        .verify(&msg, &sig.to_bytes())
        .expect("ring verifies p256's signature");
    aws_sig::UnparsedPublicKey::new(&aws_sig::ECDSA_P256_SHA256_FIXED, pk.as_bytes()).verify(&msg, &sig.to_bytes()).expect("aws-lc-rs verifies p256's signature");
    let k = k256::ecdsa::SigningKey::from_slice(&rand32()).expect("k256 key");
    let digest = rand32();
    let (ksig, recid) = k.sign_prehash_recoverable(&digest);
    let recovered = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &ksig, recid).expect("k256 recover");
    assert_eq!(&recovered, k.verifying_key(), "k256 recovers the key");
}

fn pq() {
    let (pk, sk) = cipherbird::hybrid_kem_keygen();
    let (ct, ss) = cipherbird::hybrid_kem_encapsulate(&pk).expect("cipherbird hybrid encapsulate");
    assert_eq!(cipherbird::hybrid_kem_decapsulate(&ct, &sk).expect("cipherbird hybrid decapsulate"), ss, "cipherbird hybrid kem both sides");
    let (dk, ek) = MlKem768::generate_keypair();
    let (kct, kss) = ek.encapsulate();
    assert_eq!(dk.decapsulate(&kct), kss, "ml-kem both sides");
    let aws_ek = aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, &ek.to_bytes()).expect("aws-lc-rs parses ml-kem's key");
    let (act, ass) = aws_ek.encapsulate().expect("aws-lc-rs encapsulate");
    assert_eq!(dk.decapsulate_slice(act.as_ref()).expect("ciphertext size").as_slice(), ass.as_ref(), "ml-kem aws-lc-rs to RustCrypto");
    let msg = rand_bytes(64);
    let dsa = SigningKey::<MlDsa65>::from_seed(&rand32().into());
    let sig = dsa.expanded_key().sign_randomized(&msg, b"", &mut getrandom::SysRng).expect("ml-dsa sign");
    assert!(dsa.verifying_key().verify_with_context(&msg, b"", &sig), "ml-dsa round trip");
    aws_sig::UnparsedPublicKey::new(&aws_sig::ML_DSA_65, dsa.verifying_key().encode().as_slice())
        .verify(&msg, sig.encode().as_slice())
        .expect("aws-lc-rs verifies ml-dsa's signature");
}

/// Panics unless every asymmetric primitive computes correctly here.
pub fn run() {
    ed25519();
    x25519();
    ecdsa();
    pq();
}
