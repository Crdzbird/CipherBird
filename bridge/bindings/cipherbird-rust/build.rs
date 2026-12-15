//! Locates the native library and wires up the linker and rpath so the built
//! binary or test loads it without `DYLD_LIBRARY_PATH`.
//!
//! By default it links the bundled `native/<os>-<arch>/libcipherbird` (filled
//! by `make bundle`). Set `CIPHERBIRD_LIB_DIR` to a directory holding an engine
//! build instead (for example `build/release`), and it links
//! `libcipherbird_c` (or `libcipherbird`) from there. The absolute path is
//! baked into the rpath, which suits local development and tests; a published
//! crate would use `@rpath` and a real install layout.
use std::env;
use std::path::{Path, PathBuf};

fn main() {
    let os = match env::var("CARGO_CFG_TARGET_OS").unwrap().as_str() {
        "macos"   => "darwin",
        "windows" => "win32",
        s         => s.to_string().leak() as &str,
    };
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64"  => "x86_64",
        "aarch64" => "arm64",
        s         => s.to_string().leak() as &str,
    };
    println!("cargo:rerun-if-env-changed=CIPHERBIRD_LIB_DIR");
    let (lib_dir, lib_name) = match env::var("CIPHERBIRD_LIB_DIR") {
        Ok(dir) if !dir.is_empty() => {
            let dir = PathBuf::from(dir);
            let name = engine_lib_name(&dir, os);
            (dir, name)
        }
        _ => {
            let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
            (manifest_dir.join("native").join(format!("{os}-{arch}")), "cipherbird")
        }
    };

    println!("cargo:rerun-if-changed={}", lib_dir.display());
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=dylib={lib_name}");

    if os == "darwin" || os == "linux" {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", lib_dir.display());
    }
}

fn engine_lib_name(dir: &Path, os: &str) -> &'static str {
    let ext = match os { "darwin" => "dylib", "win32" => "dll", _ => "so" };
    if dir.join(format!("libcipherbird.{ext}")).exists() { return "cipherbird"; }
    "cipherbird_c"
}
