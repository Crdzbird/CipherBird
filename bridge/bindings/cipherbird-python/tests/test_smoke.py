"""Smoke test: import the package (no path), round-trip across the boundary,
and check the ABI v4 error model."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cipherbird
from cipherbird import CipherBirdError, Status

n_pass = n_fail = 0
def ck(label, ok):
    global n_pass, n_fail
    print(f"  {'ok  ' if ok else 'FAIL'} {label}")
    if ok: n_pass += 1
    else:  n_fail += 1


def status_of(fn):
    """The status of the CipherBirdError fn raises, or None if it does not."""
    try:
        fn()
    except CipherBirdError as exc:
        return exc
    return None


cipherbird.init()
ck("version is MAJOR.MINOR.PATCH", re.fullmatch(r"\d+\.\d+\.\d+", cipherbird.version()) is not None)
ck("ABI major is 4", cipherbird.abi_major() == 4)
draws = []
quiet = None
if cipherbird.true_random_available():
    quiet = status_of(lambda: draws.extend(
        [cipherbird.true_random_bytes(32), cipherbird.true_random_bytes(48)]))
if quiet is not None:
    ck("a machine with too little noise is refused and told why",
       quiet.status == Status.E_FAILED
       and re.search("is not usable|failed its health tests", str(quiet)) is not None)
if len(draws) == 2:
    t1, t2 = draws
    ck("true random returns the length asked for", len(t1) == 32 and len(t2) == 48)
    ck("two true random draws differ", t1 != t2[:32])
e = status_of(lambda: cipherbird.true_random_bytes(0))
ck("true random refuses an empty request", e is not None and e.status == Status.E_ARGUMENT)
ck("SHA-256(b'abc') KAT",
   cipherbird.sha256(b"abc").hex() ==
   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

pub, sec = cipherbird.hybrid_kem_keygen()
ct, ss   = cipherbird.hybrid_kem_encapsulate(pub)
ss2      = cipherbird.hybrid_kem_decapsulate(ct, sec)
ck("Hybrid X25519+ML-KEM-768 round-trip", ss == ss2 and len(ss) == 32)

key = bytes(range(32))
e = status_of(lambda: cipherbird.xchacha20_encrypt(b"pt", key[:16]))
ck("wrong-length key raises E_ARGUMENT",
   e is not None and e.status == Status.E_ARGUMENT and e.status_name == "CIPHERBIRD_E_ARGUMENT")
ck("error message is non-empty ASCII", e is not None and e.message != "" and e.message.isascii())
ck("CipherBirdError is a RuntimeError", isinstance(e, RuntimeError))

env = bytearray(cipherbird.xchacha20_encrypt(b"secret", key, b"aad"))
env[-1] ^= 1
e = status_of(lambda: cipherbird.xchacha20_decrypt(bytes(env), key, b"aad"))
ck("tampered AEAD ciphertext raises E_VERIFY", e is not None and e.status == Status.E_VERIFY)
e = status_of(lambda: cipherbird.aes256gcm_decrypt(
    cipherbird.aes256gcm_encrypt(b"secret", key, b"a"), key, b"b"))
ck("AES-GCM wrong AAD raises E_VERIFY", e is not None and e.status == Status.E_VERIFY)

epk, esk = cipherbird.ed25519_keygen()
sig = bytearray(cipherbird.ed25519_sign(b"msg", esk))
ck("valid Ed25519 signature verifies", cipherbird.ed25519_verify(b"msg", bytes(sig), epk) is True)
sig[0] ^= 1
ck("corrupted Ed25519 signature returns False", cipherbird.ed25519_verify(b"msg", bytes(sig), epk) is False)
ck("wrong-length public key returns False", cipherbird.ed25519_verify(b"msg", bytes(sig), epk[:31]) is False)
e = status_of(lambda: cipherbird.ed25519_keygen_from_seed(b"short"))
ck("short Ed25519 seed raises E_ARGUMENT", e is not None and e.status == Status.E_ARGUMENT)

e = status_of(lambda: cipherbird.key_from_file_deterministic("/nonexistent/cipherbird/file.png"))
ck("missing key file raises a typed error", e is not None and e.status != Status.OK)
ck("status_name() names a code", cipherbird.status_name(Status.E_VERIFY) == "CIPHERBIRD_E_VERIFY")

print(f"\ncipherbird Python smoke: {'OK' if n_fail == 0 else 'FAILED'} ({n_pass} passed, {n_fail} failed)")
sys.exit(0 if n_fail == 0 else 1)
