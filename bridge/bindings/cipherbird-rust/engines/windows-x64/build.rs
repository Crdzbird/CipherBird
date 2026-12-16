//! Tells the `cipherbird` crate where the engine is: `native/` in a published
//! crate. A checkout of the repository has none until it is staged there.
use std::env;
use std::path::PathBuf;

fn main() {
    let here = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let engine = here.join("native/cipherbird.dll");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", engine.display());
    if engine.is_file() {
        println!("cargo:engine={}", engine.display());
    }
}
