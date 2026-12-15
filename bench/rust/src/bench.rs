//! The timed operation type and the inputs every harness module shares.
use std::hint::black_box;

/// One timed operation: `run(n)` performs n iterations of it.
pub struct Bench {
    pub lib: &'static str,
    pub op: &'static str,
    pub size: usize,
    pub notes: String,
    pub run: Box<dyn FnMut(u64)>,
}

pub const MIB: usize = 1 << 20;
pub const HASH_SIZES: [usize; 2] = [1024, MIB];
pub const SHA256_SIZES: [usize; 3] = [64, 1024, MIB];
pub const AEAD_SIZES: [usize; 3] = [64, 1024, MIB];

pub const ARGON_TIME: u32 = 3;
pub const ARGON_MEM_KIB: u32 = 65536;
pub const ARGON_KEY_LEN: usize = 32;
pub const ARGON_PASSWORD: &str = "correct horse battery staple";

/// A bench that calls `body` once per iteration and keeps its result alive.
pub fn bench<T, F>(lib: &'static str, op: &'static str, size: usize, notes: &str, mut body: F) -> Bench
where
    F: FnMut() -> T + 'static,
{
    Bench {
        lib,
        op,
        size,
        notes: notes.to_string(),
        run: Box::new(move |n| {
            for _ in 0..n {
                black_box(body());
            }
        }),
    }
}

/// `n` bytes from the operating system's CSPRNG.
pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("getrandom");
    b
}

/// 32 bytes from the operating system's CSPRNG.
pub fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("getrandom");
    b
}
