//! The README's quick start: AEAD, the hybrid signature, the hybrid KEM,
//! Argon2id, a recipe envelope and a typed error.
use cipherbird::{status, Secret};

fn main() -> Result<(), cipherbird::Error> {
    cipherbird::init();
    println!("engine {}", cipherbird::version());

    if cipherbird::true_random_available() {
        let draws = cipherbird::true_random_bytes(32)
            .and_then(|seed| cipherbird::true_random_bytes(32).map(|other| (seed, other)));
        match draws {
            Ok((seed, other)) => {
                assert_eq!(seed.len(), 32);
                assert_ne!(seed, other);
                println!("true random seed: {} bytes", seed.len());
            }
            Err(quiet) => {
                assert!(
                    quiet.message.contains("is not usable")
                        || quiet.message.contains("failed its health tests")
                );
                println!("true random refused, too little timing noise here");
            }
        }
    }
    assert!(cipherbird::true_random_bytes(0).is_err());

    let key = Secret::new(cipherbird::random_bytes(32)?);
    let sealed = cipherbird::committing_encrypt(b"meet at dawn", &key, b"thread 7")?;
    let opened = cipherbird::committing_decrypt(&sealed, &key, b"thread 7")?;
    println!("{}", String::from_utf8_lossy(&opened));

    let (public, secret) = cipherbird::hybrid_sig_keygen();
    let signature = cipherbird::hybrid_sig_sign(b"release 2.0.0", &secret)?;
    println!("{}", cipherbird::hybrid_sig_verify(b"release 2.0.0", &signature, &public));

    let (pk, sk) = cipherbird::hybrid_kem_keygen();
    let (ciphertext, shared) = cipherbird::hybrid_kem_encapsulate(&pk)?;
    println!("{}", shared == cipherbird::hybrid_kem_decapsulate(&ciphertext, &sk)?);

    let salt = cipherbird::random_bytes(16)?;
    let derived = cipherbird::argon2id_derive("correct horse", &salt, 32, 3, 128 << 20)?;
    println!("{} bytes", derived.len());

    let recipe = cipherbird::maximum_security().with_passphrase("correct horse");
    let envelope = recipe.seal(b"secret").expect("seal");
    assert_eq!(recipe.open(&envelope).expect("open"), b"secret");

    let wrong = cipherbird::random_bytes(32)?;
    let err = cipherbird::committing_decrypt(&sealed, &wrong, b"thread 7").unwrap_err();
    assert_eq!(err.status, status::E_VERIFY);
    println!("{}: {}", err.status_name, err.message);
    Ok(())
}
