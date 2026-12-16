//! Finds the CipherBird engine and links it.
//!
//! The engine is the first of:
//!
//! 1. the shared library `CIPHERBIRD_LIBRARY` names;
//! 2. `libcipherbird.<ext>` or `libcipherbird_c.<ext>` in the directory
//!    `CIPHERBIRD_LIB_DIR` names (for example `build/release`);
//! 3. the one the `cipherbird-engine-<platform>` crate of the target carries.
//!
//! On macOS and Linux that crate carries a static archive, so the program
//! needs no CipherBird file at run time. On Windows it carries
//! `cipherbird.dll`: `cargo run` and `cargo test` find it, and a program
//! shipped elsewhere carries it next to the executable.
//!
//! A shared library of your own (1 and 2) is linked through `OUT_DIR` under
//! both names an engine can have. `cargo run` and `cargo test` find it there.
use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CIPHERBIRD_LIBRARY");
    println!("cargo:rerun-if-env-changed=CIPHERBIRD_LIB_DIR");
    if env::var_os("DOCS_RS").is_some() {
        return;
    }
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let own = own_engine(&os);
    let engine = own.clone().or_else(packed_engine).unwrap_or_else(|| no_engine(&os));
    if !engine.is_file() {
        panic!("cipherbird: no engine at {}", engine.display());
    }
    let engine = engine.canonicalize().unwrap();
    println!("cargo:rerun-if-changed={}", engine.display());
    println!("cargo:rustc-link-search=native={}", out.display());
    if os == "windows" {
        place(&engine, &out.join("cipherbird.dll"));
        return;
    }
    if own.is_none() {
        place(&engine, &out.join("libcipherbird_c.a"));
        println!("cargo:rustc-link-lib=static=cipherbird_c");
        println!("cargo:rustc-link-lib={}", if os == "macos" { "c++" } else { "stdc++" });
        return;
    }
    for name in ["cipherbird", "cipherbird_c"] {
        place(&engine, &out.join(format!("lib{name}.{}", extension(&os))));
    }
    println!("cargo:rustc-link-lib=dylib=cipherbird");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", out.display());
}

/// The engine file the platform crate announced through its `links` key.
fn packed_engine() -> Option<PathBuf> {
    env::vars()
        .find(|(name, _)| name.starts_with("DEP_CIPHERBIRD_ENGINE_") && name.ends_with("_ENGINE"))
        .map(|(_, path)| PathBuf::from(path))
}

/// The shared library the environment names.
fn own_engine(os: &str) -> Option<PathBuf> {
    let named = |name: &str| env::var(name).ok().filter(|value| !value.is_empty());
    named("CIPHERBIRD_LIBRARY")
        .map(PathBuf::from)
        .or_else(|| named("CIPHERBIRD_LIB_DIR").map(|dir| in_dir(Path::new(&dir), os)))
}

fn in_dir(dir: &Path, os: &str) -> PathBuf {
    let names = ["libcipherbird", "cipherbird", "libcipherbird_c"];
    let files = names.map(|name| dir.join(format!("{name}.{}", extension(os))));
    files.iter().find(|file| file.is_file()).unwrap_or(&files[0]).clone()
}

fn extension(os: &str) -> &'static str {
    match os {
        "macos" => "dylib",
        "windows" => "dll",
        _ => "so",
    }
}

fn no_engine(os: &str) -> PathBuf {
    panic!(
        "cipherbird: no engine for {os} on {}. One is included for macOS (arm64, x64), \
         Linux with glibc (x64, arm64) and Windows x64. For another system, build the engine \
         and set CIPHERBIRD_LIBRARY to the shared library (see README.md)",
        env::var("CARGO_CFG_TARGET_ARCH").unwrap()
    )
}

#[cfg(unix)]
fn place(engine: &Path, target: &Path) {
    let _ = std::fs::remove_file(target);
    std::os::unix::fs::symlink(engine, target).unwrap();
}

#[cfg(not(unix))]
fn place(engine: &Path, target: &Path) {
    std::fs::copy(engine, target).unwrap();
}
