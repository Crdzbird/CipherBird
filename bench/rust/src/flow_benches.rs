//! The checks and the timed rows of the flow-* operations for every stack.
use crate::bench::*;
use crate::flows::{self, Es256, Kdf, Kem, Stack};
use crate::flows_awslc::AwsLc;
use crate::flows_cipherbird::CipherBird;
use crate::flows_ring::Ring;
use crate::flows_rustcrypto::RustCrypto;
use std::sync::Arc;

/// The tree root of 1024 leaves of 64 zero bytes.
const MERKLE_ZERO_ROOT: &str = "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220";
const BACKUP: usize = 16 * MIB;

/// The inputs every stack works on.
struct Inputs {
    key: Vec<u8>,
    msg: Vec<u8>,
    token: Vec<u8>,
    password: Vec<u8>,
    salt: Vec<u8>,
    file: Vec<u8>,
    data: Vec<u8>,
    leaves: Vec<u8>,
}

/// A stack with its library column and note.
struct Rows<S> {
    lib: &'static str,
    notes: &'static str,
    stack: Arc<S>,
    inputs: Arc<Inputs>,
}

impl<S: Stack> Rows<S> {
    fn new(lib: &'static str, notes: &'static str, stack: S, inputs: &Arc<Inputs>) -> Self {
        Rows {
            lib,
            notes,
            stack: Arc::new(stack),
            inputs: inputs.clone(),
        }
    }

    fn row<T: 'static>(
        &self,
        op: &'static str,
        size: usize,
        body: impl Fn(&S, &Inputs) -> T + 'static,
    ) -> Bench {
        let (s, i) = (self.stack.clone(), self.inputs.clone());
        bench(self.lib, op, size, self.notes, move || body(&s, &i))
    }

    /// The workflows that need nothing beyond `Stack`.
    fn common(&self) -> Vec<Bench> {
        let (s, i) = (self.stack.clone(), self.inputs.clone());
        let sealed = s.seal(&i.key, &i.msg);
        vec![
            self.row("flow-signed-message", 1024, |s, i| {
                flows::signed_message(s, &i.key, &i.msg)
            }),
            self.row("flow-encrypted-backup", BACKUP, |s, i| {
                flows::encrypted_backup(s, &i.key, &i.data)
            }),
            self.row("flow-merkle-tree", flows::LEAVES * flows::LEAF, |s, i| {
                flows::merkle_root(s, &i.leaves)
            }),
            Bench {
                lib: self.lib,
                op: "flow-parallel-api",
                size: 1024,
                notes: self.notes.to_string(),
                run: Box::new(move |n| flows::parallel_api(&*s, &i.key, &sealed, n)),
            },
        ]
    }

    fn pq(&self) -> Bench
    where
        S: Kem,
    {
        self.row("flow-pq-message", 1024, |s, i| flows::pq_message(s, &i.msg))
    }

    fn token(&self) -> Bench
    where
        S: Es256,
    {
        self.row("flow-token-es256", 256, |s, i| {
            flows::token_es256(s, &i.token)
        })
    }

    fn password(&self) -> Bench
    where
        S: Kdf,
    {
        self.row("flow-password-file", MIB, |s, i| {
            flows::password_file(s, &i.password, &i.salt, &i.file)
        })
    }
}

/// 32 random printable bytes: the engine takes passwords as C strings, so a
/// raw random one could hold a NUL byte the binding rejects.
fn password() -> Vec<u8> {
    hex(&rand_bytes(16)).into_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn check_common<S: Stack>(lib: &str, s: &S, foreign_key: &[u8], foreign: &[u8], plain: &[u8]) {
    let (key, msg) = (rand_bytes(32), rand_bytes(1024));
    assert_eq!(s.open(&key, &s.seal(&key, &msg)), msg, "{lib} flow seal");
    let back = s.open(foreign_key, foreign);
    assert_eq!(back, plain, "{lib} flow opens cipherbird's message");
    let sig = s.sign(&msg);
    assert!(s.verify(&msg, sig.as_ref()), "{lib} flow ed25519");
    let other = rand_bytes(1024);
    assert!(
        !s.verify(&other, sig.as_ref()),
        "{lib} flow ed25519 rejects"
    );
    let data = rand_bytes(4 * flows::CHUNK);
    let restored = flows::encrypted_backup(s, &key, &data);
    assert!(restored == data, "{lib} flow backup restores");
    let root = flows::merkle_root(s, &vec![0; flows::LEAVES * flows::LEAF]);
    assert_eq!(hex(&root), MERKLE_ZERO_ROOT, "{lib} flow merkle root");
}

fn check_kem<S: Kem>(lib: &str, s: &S) {
    let (ct, key) = s.encaps();
    assert_eq!(key.as_ref().len(), 32, "{lib} flow kem key size");
    let back = s.decaps(&ct);
    assert_eq!(back.as_ref(), key.as_ref(), "{lib} flow kem both sides");
}

fn check_es256<S: Es256>(lib: &str, s: &S) {
    let (msg, other) = (rand_bytes(256), rand_bytes(256));
    let sig = s.sign_p256(&msg);
    assert!(s.verify_p256(&msg, sig.as_ref()), "{lib} flow p256");
    let wrong = s.verify_p256(&other, sig.as_ref());
    assert!(!wrong, "{lib} flow p256 rejects");
}

/// Panics unless every stack computes every step correctly.
pub fn check() {
    let (cb, rc, aws, ring) = stacks();
    let (key, msg) = (rand_bytes(32), rand_bytes(1024));
    let sealed = cb.seal(&key, &msg);
    check_common("cipherbird", &cb, &key, &sealed, &msg);
    check_common("RustCrypto + dalek", &rc, &key, &sealed, &msg);
    check_common("aws-lc-rs", &aws, &key, &sealed, &msg);
    check_common("ring", &ring, &key, &sealed, &msg);
    check_kem("cipherbird", &cb);
    check_kem("RustCrypto + dalek", &rc);
    check_kem("aws-lc-rs", &aws);
    check_es256("RustCrypto + dalek", &rc);
    check_es256("aws-lc-rs", &aws);
    check_es256("ring", &ring);
    let (password, salt) = (password(), rand_bytes(16));
    let derived = cb.derive(&password, &salt);
    let theirs = rc.derive(&password, &salt);
    assert_eq!(derived.as_ref(), theirs.as_ref(), "flow argon2id");
    let ikm = rand_bytes(64);
    let combined = crate::flows_rustcrypto::combine(&ikm[..32], &ikm[32..]);
    let theirs = crate::flows_awslc::combine(&ikm[..32], &ikm[32..]);
    assert_eq!(combined, theirs, "flow hkdf RustCrypto vs aws-lc-rs");
}

fn stacks() -> (CipherBird, RustCrypto, AwsLc, Ring) {
    (
        CipherBird::new(),
        RustCrypto::new(),
        AwsLc::new(),
        Ring::new(),
    )
}

/// Every workflow each stack can run.
pub fn benches() -> Vec<Bench> {
    let inputs = Arc::new(Inputs {
        key: rand_bytes(32),
        msg: rand_bytes(1024),
        token: rand_bytes(256),
        password: password(),
        salt: rand_bytes(16),
        file: rand_bytes(MIB),
        data: rand_bytes(BACKUP),
        leaves: rand_bytes(flows::LEAVES * flows::LEAF),
    });
    let (cb, rc, aws, ring) = stacks();
    let cb = Rows::new("cipherbird", crate::flows_cipherbird::NOTE, cb, &inputs);
    let rc = Rows::new(
        "RustCrypto + dalek",
        crate::flows_rustcrypto::NOTE,
        rc,
        &inputs,
    );
    let aws = Rows::new("aws-lc-rs + argon2", crate::flows_awslc::NOTE, aws, &inputs);
    let ring = Rows::new("ring", crate::flows_ring::NOTE, ring, &inputs);
    let mut out = cb.common();
    out.extend([cb.pq(), cb.password()]);
    out.extend(rc.common());
    out.extend([rc.pq(), rc.token(), rc.password()]);
    out.extend(aws.common());
    out.extend([aws.pq(), aws.token(), aws.password()]);
    out.extend(ring.common());
    out.push(ring.token());
    out
}
