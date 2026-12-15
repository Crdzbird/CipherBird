//! Times CipherBird's Rust binding against RustCrypto, the blake3 crate, ring
//! and aws-lc-rs, and writes the records bench/README.md describes.
//!
//! `bench-rust [--quick] --out FILE --engine LIBRARY`
mod awslc_ops;
mod bench;
mod cb;
mod checks_asym;
mod checks_sym;
mod engine;
mod flow_benches;
mod flows;
mod flows_awslc;
mod flows_cipherbird;
mod flows_ring;
mod flows_rustcrypto;
mod measure;
mod record;
mod ring_ops;
mod ringlike;
mod rustcrypto_asym;
mod rustcrypto_pq;
mod rustcrypto_sym;

use std::io::Write;

/// The library column and the version a record carries. A RustCrypto or dalek
/// bench names its crate after a slash, as in `RustCrypto/sha2`.
fn lib_and_version(lib: &'static str) -> (&'static str, String) {
    let (family, krate) = lib.split_once('/').unwrap_or((lib, lib));
    let locked = match krate {
        "cipherbird" => return (family, format!("engine {}", cipherbird::version())),
        "aws-lc-rs" => return (family, format!("{} (aws-lc-sys {})", env!("LOCKED_AWS_LC_RS"), env!("LOCKED_AWS_LC_SYS"))),
        "sha2" => env!("LOCKED_SHA2"),
        "blake2" => env!("LOCKED_BLAKE2"),
        "hmac" => env!("LOCKED_HMAC"),
        "chacha20poly1305" => env!("LOCKED_CHACHA20POLY1305"),
        "aes-gcm" => env!("LOCKED_AES_GCM"),
        "argon2" => env!("LOCKED_ARGON2"),
        "p256" => env!("LOCKED_P256"),
        "k256" => env!("LOCKED_K256"),
        "ml-kem" => env!("LOCKED_ML_KEM"),
        "ml-dsa" => env!("LOCKED_ML_DSA"),
        "ed25519-dalek" => env!("LOCKED_ED25519_DALEK"),
        "x25519-dalek" => env!("LOCKED_X25519_DALEK"),
        "blake3" => return (family, env!("LOCKED_BLAKE3").to_string()),
        "ring" => return (family, env!("LOCKED_RING").to_string()),
        "RustCrypto + dalek" => return (family, rustcrypto_stack_version()),
        "aws-lc-rs + argon2" => return (family, format!("{} with argon2 {}", env!("LOCKED_AWS_LC_RS"), env!("LOCKED_ARGON2"))),
        other => panic!("no version for {other}"),
    };
    (family, format!("{krate} {locked}"))
}

/// The versions of the crates the RustCrypto workflows use.
fn rustcrypto_stack_version() -> String {
    [
        ("aes-gcm", env!("LOCKED_AES_GCM")),
        ("sha2", env!("LOCKED_SHA2")),
        ("hmac", env!("LOCKED_HMAC")),
        ("argon2", env!("LOCKED_ARGON2")),
        ("p256", env!("LOCKED_P256")),
        ("ml-kem", env!("LOCKED_ML_KEM")),
        ("ed25519-dalek", env!("LOCKED_ED25519_DALEK")),
        ("x25519-dalek", env!("LOCKED_X25519_DALEK")),
    ]
    .map(|(krate, version)| format!("{krate} {version}"))
    .join(", ")
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = arg(&args, "--out").expect("--out FILE");
    let engine = arg(&args, "--engine").or_else(|| std::env::var("CIPHERBIRD_LIBRARY").ok()).expect("--engine LIBRARY");
    let plan = if args.iter().any(|a| a == "--quick") { &measure::QUICK } else { &measure::FULL };
    eprintln!("engine {}", engine::check(&engine));
    checks_sym::run();
    checks_asym::run();
    flow_benches::check();
    eprintln!("correctness checks passed");
    let mut benches = cb::benches();
    benches.extend(rustcrypto_sym::benches());
    benches.extend(rustcrypto_asym::benches());
    benches.extend(rustcrypto_pq::benches());
    benches.extend(ring_ops::benches());
    benches.extend(awslc_ops::benches());
    benches.extend(flow_benches::benches());
    let mut lines = String::new();
    for mut b in benches {
        let m = measure::measure(plan, &mut b.run);
        eprintln!("{:<14} {:<28} {:>8} {:>14.1} ns", b.lib, b.op, b.size, m.ns_per_op);
        let (lib, version) = lib_and_version(b.lib);
        lines.push_str(&record::record(lib, &version, &b, &m));
        lines.push('\n');
    }
    if let Some(dir) = std::path::Path::new(&out).parent() {
        std::fs::create_dir_all(dir).expect("create the results directory");
    }
    std::fs::File::create(&out).and_then(|mut f| f.write_all(lines.as_bytes())).expect("write the results");
    eprintln!("wrote {out}");
}
