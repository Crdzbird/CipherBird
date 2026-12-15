//! Reads the exact version of every compared crate from Cargo.lock, the file
//! that decides what is compiled into the harness, and hands each to the
//! harness as a `LOCKED_<CRATE>` compile-time variable. Also records
//! `CIPHERBIRD_LIB_DIR` as an rpath of the harness: the binding's own build
//! script adds one, but Cargo applies a dependency's link arguments only to
//! that dependency's targets, not to the binaries that depend on it.
use std::fs;

const CRATES: &[&str] = &[
    "sha2", "blake2", "hmac", "chacha20poly1305", "aes-gcm", "ed25519-dalek",
    "x25519-dalek", "p256", "k256", "ml-kem", "ml-dsa", "argon2", "blake3", "ring",
    "aws-lc-rs", "aws-lc-sys",
];

fn main() {
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-env-changed=CIPHERBIRD_LIB_DIR");
    let lib_dir = std::env::var("CIPHERBIRD_LIB_DIR").expect("CIPHERBIRD_LIB_DIR names the engine directory (run.sh sets it)");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{lib_dir}");
    let lock = fs::read_to_string("Cargo.lock").expect("bench/rust/Cargo.lock");
    for name in CRATES {
        let version = locked_version(&lock, name).unwrap_or_else(|| panic!("{name} is not in Cargo.lock"));
        let var = name.to_uppercase().replace('-', "_");
        println!("cargo:rustc-env=LOCKED_{var}={version}");
    }
}

fn locked_version(lock: &str, name: &str) -> Option<String> {
    let wanted = format!("name = \"{name}\"");
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line.trim() == wanted {
            let next = lines.next()?;
            return next.trim().strip_prefix("version = \"")?.strip_suffix('"').map(str::to_string);
        }
    }
    None
}
