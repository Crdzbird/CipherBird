//! Smoke test: load the native lib, round-trip across the boundary, and check
//! the ABI v4 error model.
use cipherbird::status;

fn main() {
    let mut pass = 0;
    let mut fail = 0;
    let mut ck = |label: &str, ok: bool| {
        println!("  {} {}", if ok { "ok  " } else { "FAIL" }, label);
        if ok { pass += 1 } else { fail += 1 }
    };

    cipherbird::init();
    ck(
        "version is MAJOR.MINOR.PATCH",
        { let v = cipherbird::version(); v.split('.').count() == 3 && v.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) },
    );
    ck("ABI major is 4", cipherbird::abi_major() == 4);

    let hex = cipherbird::sha256(b"abc").unwrap().iter().map(|b| format!("{:02x}", b)).collect::<String>();
    ck("SHA-256(b\"abc\") KAT",
       hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    let (pub_, sec) = cipherbird::hybrid_kem_keygen();
    let (ct, ss)    = cipherbird::hybrid_kem_encapsulate(&pub_).unwrap();
    let ss2         = cipherbird::hybrid_kem_decapsulate(&ct, &sec).unwrap();
    ck("Hybrid X25519+ML-KEM-768 round-trip", ss == ss2 && ss.len() == 32);

    let key: Vec<u8> = (0u8..32).collect();
    let e = cipherbird::xchacha20_encrypt(b"pt", &key[..16], b"").unwrap_err();
    ck("wrong-length key returns E_ARGUMENT",
       e.status == status::E_ARGUMENT && e.status_name == "CIPHERBIRD_E_ARGUMENT");
    ck("error message is non-empty ASCII", !e.message.is_empty() && e.message.is_ascii());
    let as_string: String = e.clone().into();
    ck("Error converts into a String naming the status", as_string.starts_with("CIPHERBIRD_E_ARGUMENT"));

    let mut env = cipherbird::xchacha20_encrypt(b"secret", &key, b"aad").unwrap();
    let last = env.len() - 1;
    env[last] ^= 1;
    let r = cipherbird::xchacha20_decrypt(&env, &key, b"aad");
    ck("tampered AEAD ciphertext returns E_VERIFY", matches!(r, Err(ref e) if e.status == status::E_VERIFY));
    let gcm = cipherbird::aes256gcm_encrypt(b"secret", &key, b"a").unwrap();
    let r = cipherbird::aes256gcm_decrypt(&gcm, &key, b"b");
    ck("AES-GCM wrong AAD returns E_VERIFY", matches!(r, Err(ref e) if e.status == status::E_VERIFY));

    let (epk, esk) = cipherbird::ed25519_keygen();
    let mut sig = cipherbird::ed25519_sign(b"msg", &esk).unwrap();
    ck("valid Ed25519 signature verifies", cipherbird::ed25519_verify(b"msg", &sig, &epk));
    sig[0] ^= 1;
    ck("corrupted Ed25519 signature returns false", !cipherbird::ed25519_verify(b"msg", &sig, &epk));
    ck("wrong-length public key returns false", !cipherbird::ed25519_verify(b"msg", &sig, &epk[..31]));
    std::panic::set_hook(Box::new(|_| {}));
    let short_seed = std::panic::catch_unwind(|| cipherbird::ed25519_keygen_from_seed(b"short"));
    let _ = std::panic::take_hook();
    ck("short Ed25519 seed panics", short_seed.is_err());

    let r = cipherbird::key_from_file_deterministic("/nonexistent/cipherbird/file.png");
    ck("missing key file returns a typed error", matches!(r, Err(ref e) if e.status != status::OK));
    ck("status_name names a code", cipherbird::status_name(status::E_VERIFY) == "CIPHERBIRD_E_VERIFY");

    println!("\ncipherbird Rust smoke: {} ({} passed, {} failed)",
             if fail == 0 { "OK" } else { "FAILED" }, pass, fail);
    std::process::exit(if fail == 0 { 0 } else { 1 });
}
