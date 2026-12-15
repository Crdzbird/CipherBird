//! Finds the CipherBird engine and wires up the linker and rpath, so a built
//! binary, example or test loads it without `DYLD_LIBRARY_PATH` or
//! `LD_LIBRARY_PATH`.
//!
//! The engine is the first of:
//!
//! 1. the file `CIPHERBIRD_LIBRARY` names;
//! 2. `libcipherbird.<ext>` or `libcipherbird_c.<ext>` in the directory
//!    `CIPHERBIRD_LIB_DIR` names (for example `build/release`);
//! 3. `native/<os>-<arch>/libcipherbird.<ext>` in this crate, which
//!    `make bundle` fills.
//!
//! An engine's install name (macOS) or soname (Linux) is
//! `libcipherbird_c` when it comes from a release or the Engines workflow
//! and `libcipherbird` when `make bundle` copied it here. The build links
//! the engine through `OUT_DIR`, where it is reachable under both names, so
//! either kind loads. The rpath is the absolute `OUT_DIR`, which suits
//! development and tests; a program shipped elsewhere carries the engine
//! next to it and sets its own rpath.
use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=CIPHERBIRD_LIBRARY");
    println!("cargo:rerun-if-env-changed=CIPHERBIRD_LIB_DIR");
    let os = target_os();
    let engine = find_engine(&os);
    println!("cargo:rerun-if-changed={}", engine.display());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ext = extension(&os);
    for name in ["cipherbird", "cipherbird_c"] {
        let link = out.join(format!("lib{name}.{ext}"));
        let _ = std::fs::remove_file(&link);
        expose(&engine, &link);
    }
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=dylib=cipherbird");
    if os == "darwin" || os == "linux" {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", out.display());
    }
}

fn target_os() -> String {
    match env::var("CARGO_CFG_TARGET_OS").unwrap().as_str() {
        "macos" => "darwin".to_string(),
        "windows" => "win32".to_string(),
        other => other.to_string(),
    }
}

fn target_arch() -> String {
    match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "x64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

fn extension(os: &str) -> &'static str {
    match os {
        "darwin" => "dylib",
        "win32" => "dll",
        _ => "so",
    }
}

fn find_engine(os: &str) -> PathBuf {
    let ext = extension(os);
    let chosen = match (env::var("CIPHERBIRD_LIBRARY"), env::var("CIPHERBIRD_LIB_DIR")) {
        (Ok(file), _) if !file.is_empty() => PathBuf::from(file),
        (_, Ok(dir)) if !dir.is_empty() => in_dir(Path::new(&dir), ext),
        _ => PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("native")
            .join(format!("{os}-{}", target_arch()))
            .join(format!("libcipherbird.{ext}")),
    };
    if !chosen.is_file() {
        panic!(
            "cipherbird: no engine at {}; set CIPHERBIRD_LIBRARY to the engine file, \
             CIPHERBIRD_LIB_DIR to its directory, or run `make bundle` (see README.md)",
            chosen.display()
        );
    }
    chosen.canonicalize().unwrap()
}

fn in_dir(dir: &Path, ext: &str) -> PathBuf {
    let bundled = dir.join(format!("libcipherbird.{ext}"));
    if bundled.is_file() {
        return bundled;
    }
    dir.join(format!("libcipherbird_c.{ext}"))
}

#[cfg(unix)]
fn expose(engine: &Path, link: &Path) {
    std::os::unix::fs::symlink(engine, link).unwrap();
}

#[cfg(not(unix))]
fn expose(engine: &Path, link: &Path) {
    std::fs::copy(engine, link).unwrap();
}
