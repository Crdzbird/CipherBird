"""CipherBird through the cipherbird Python package (ctypes over the C ABI v4
engine). The package wraps SHA-256, XChaCha20-Poly1305, AES-256-GCM, Ed25519,
the hybrid KEM and Argon2id among the README operations; nothing else is timed."""
import cipherbird as cb

from harness.cases import ARGON2_LEN, ARGON2_M_KIB, ARGON2_T, Case, Suite, argon2_password, fresh, sized
from harness.check import ABC, KAT, KAT_ARGON2, expect_hex, expect_raises, expect_same, expect_true, tampered

NONCE_NOTE = "the engine draws a random nonce per call and returns nonce||ciphertext||tag"


def _check() -> None:
    k = KAT_ARGON2
    expect_hex("sha256", cb.sha256(ABC), KAT["sha256"])
    expect_hex("argon2id", cb.argon2id_derive_bytes(k["password"], k["salt"], 32, k["t"], k["m_kib"] * 1024),
               KAT["argon2id"])
    key = fresh(32)
    for name, enc, dec in (("xchacha20poly1305", cb.xchacha20_encrypt, cb.xchacha20_decrypt),
                           ("aes256gcm", cb.aes256gcm_encrypt, cb.aes256gcm_decrypt)):
        ct = enc(ABC, key)
        expect_same(name, dec(ct, key), ABC)
        expect_raises(name, lambda: dec(tampered(ct), key))
    pk, sk = cb.ed25519_keygen()
    expect_true("ed25519", cb.ed25519_verify(ABC, cb.ed25519_sign(ABC, sk), pk))
    hpk, hsk = cb.hybrid_kem_keygen()
    ct, ss = cb.hybrid_kem_encapsulate(hpk)
    expect_same("hybrid kem", cb.hybrid_kem_decapsulate(ct, hsk), ss)


def _hybrid_kem(pk: bytes, sk: bytes) -> bytes:
    ct, _ = cb.hybrid_kem_encapsulate(pk)
    return cb.hybrid_kem_decapsulate(ct, sk)


def _open_case(key: bytes):
    def make(m: bytes):
        ct = cb.aes256gcm_encrypt(m, key)
        return lambda: cb.aes256gcm_decrypt(ct, key)
    return make


def _cases() -> list[Case]:
    key = fresh(32)
    salt = fresh(16)
    password = argon2_password()
    m = fresh(64)
    pk, sk = cb.ed25519_keygen()
    sig = cb.ed25519_sign(m, sk)
    hpk, hsk = cb.hybrid_kem_keygen()
    return [
        *sized("sha256", lambda msg: lambda: cb.sha256(msg)),
        *sized("xchacha20poly1305", lambda msg: lambda: cb.xchacha20_encrypt(msg, key), NONCE_NOTE),
        *sized("aes256gcm", lambda msg: lambda: cb.aes256gcm_encrypt(msg, key), NONCE_NOTE),
        *sized("aes256gcm-open", _open_case(key), "input is nonce||ciphertext||tag"),
        Case("argon2id", 32, lambda: cb.argon2id_derive_bytes(password, salt, ARGON2_LEN, ARGON2_T, ARGON2_M_KIB * 1024)),
        Case("ed25519-keygen", 0, cb.ed25519_keygen),
        Case("ed25519-sign", 64, lambda: cb.ed25519_sign(m, sk)),
        Case("ed25519-verify", 64, lambda: cb.ed25519_verify(m, sig, pk)),
        Case("hybrid-kem-x25519-mlkem768", 0, lambda: _hybrid_kem(hpk, hsk), "CipherBird hybrid combiner (not X-Wing)"),
    ]


def load() -> Suite:
    """The cipherbird suite."""
    cb.init()
    notes = f"engine {cb.version()} through ctypes; every input is copied into a scratch buffer that is wiped"
    return Suite("cipherbird", cb.__version__, notes, _check, _cases)
