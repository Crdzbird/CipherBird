//! Tells the `cipherbird` crate where the engine is: `native/` in a published
//! crate, and the archive the Go module ships in a checkout of the repository.
use std::env;
use std::path::PathBuf;

fn main() {
    let here = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let packed = here.join("native/libcipherbird_c.a");
    let checkout = here.join("../../../go/cipherbird/libcipherbird_c_darwin_amd64.a");
    let engine = if packed.is_file() { packed } else { checkout };
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", engine.display());
    if engine.is_file() {
        println!("cargo:engine={}", engine.display());
    }
}
