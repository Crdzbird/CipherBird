/**
 * CipherBird for Node.js: the CipherBird engine over koffi, with the same
 * surface as the cipherbird Dart packages. Every byte argument accepts a
 * Buffer, a Uint8Array or a string (UTF-8); every byte result is a Buffer.
 */

/** Any byte input: a Buffer, a Uint8Array, or a string taken as UTF-8. */
export type Bytes = Buffer | Uint8Array | string;
/**
 * An opaque native handle (keyring, vault, entropy source, stream state). Free it with its *Free function and use it
 * only on the thread that made it.
 */
export type Handle = unknown;

/** A key pair: publicKey and secretKey, with the sizes of the algorithm that made it. */
export interface KeyPair { publicKey: Buffer; secretKey: Buffer; }
/** A KEM encapsulation: the ciphertext to send to the key owner and the 32-byte sharedSecret to keep. */
export interface Encapsulation { ciphertext: Buffer; sharedSecret: Buffer; }
/**
 * A vault packet: the ciphertext, its Ed25519 signature and the kdfSalt its key was derived under. packetSerialise
 * turns it into bytes.
 */
export interface Packet { ciphertext: Buffer; signature: Buffer; kdfSalt: Buffer; }
/**
 * An asymmetric vault bundle: the X25519 box pair (boxPublic, boxSecret) and the Ed25519 signing pair (signPublic,
 * signSecret).
 */
export interface AsymBundle { boxPublic: Buffer; boxSecret: Buffer; signPublic: Buffer; signSecret: Buffer; }
/** The six domain-separated keys a media entropy source derives (entropyDeriveAll). */
export interface DerivedKeys {
  /**
   * symmetricKey, vaultMasterKey, signingSeed, boxSeed and streamKey are independent keys; rawEntropy is the 64-byte
   * mixed entropy behind them.
   */
  symmetricKey: Buffer; vaultMasterKey: Buffer; signingSeed: Buffer; boxSeed: Buffer; streamKey: Buffer; rawEntropy: Buffer;
}
/** What an entropy source read: the source path, fileSize in bytes, chunksRead and the estimated entropyBits. */
export interface EntropyInfo { path: string; fileSize: number; chunksRead: number; entropyBits: number; }
/**
 * Public metadata of a sealed envelope (sealedInspect), no secrets: the format version, the suite (1 Flagship, 2
 * Fortress), whether it is a stream, the 16-byte recipient fingerprint and the KEM ciphertext length.
 */
export interface SealedInfo { version: number; suite: number; streaming: boolean; fingerprint: Buffer; kemCiphertextLen: number; }
/**
 * Options of the sealed-messaging calls: aad is authenticated but not encrypted, purpose binds the envelope to one
 * use. Open with the same values; the streaming calls take only purpose.
 */
export interface SealedOptions { aad?: Bytes | null; purpose?: Bytes | null; }

/** Overwrite a Buffer or typed array with zeros. */
export function wipe<T extends { fill(v: number): unknown }>(bytes: T): T;

/** Secret material with a definite end of life: wipe() zeros it and every later access throws. */
export class Secret {
  /** Wraps bytes without copying them (a string is encoded into a new Buffer). */
  constructor(bytes: Bytes);
  /** Takes ownership of bytes without copying them. */
  static take(bytes: Bytes): Secret;
  /** A private copy of bytes; the caller still owns the original. */
  static copy(bytes: Bytes): Secret;
  /** The secret bytes; throws Error once wiped. */
  readonly bytes: Buffer;
  /** The length in bytes; still readable after wipe(). */
  readonly length: number;
  /** Whether wipe() has run. */
  readonly wiped: boolean;
  /** Overwrites the bytes with zeros; every later read of bytes throws. Safe to call twice. */
  wipe(): void;
}
/** The Dart packages' name for Secret: the same class. */
export const SecretBytes: typeof Secret;

/**
 * Initialises the engine (libsodium, and libcrypto's first-use work); call it once at startup. Throws CipherBirdError
 * on failure.
 */
export function init(): void;
/** The engine version string, MAJOR.MINOR.PATCH. */
export function version(): string;
/** The engine's C ABI version: major in the high 16 bits, minor in the low 16. */
export function abiVersion(): number;
/** The C ABI major version this package requires (4); the engine refuses to load under any other. */
export const ABI_MAJOR: 4;

/** The CIPHERBIRD_* status codes of C ABI v4. New codes may appear in a minor engine version. */
export const Status: Readonly<{
  ok: 0; argument: 1; verify: 2; format: 3; unavailable: 4; nomem: 5;
  buffer: 6; state: 7; io: 8; limit: 9; failed: 10; internal: 11;
}>;
/** The CIPHERBIRD_* name of a status, such as 'CIPHERBIRD_E_VERIFY'. */
export function statusName(status: number): string;
/**
 * A failed engine call: status is the CIPHERBIRD_* code (a value of Status),
 * statusName its name and message the engine's text for this failure. The
 * token RangeErrors carry the same fields and answer instanceof CipherBirdError.
 */
export class CipherBirdError extends Error {
  /** A failure with status, a value of Status; the message defaults to the status name. */
  constructor(status: number, message?: string, statusName?: string);
  /** The CIPHERBIRD_* status code, a value of Status; branch on it rather than on the message. */
  readonly status: number;
  /** The CIPHERBIRD_* name of status, such as 'CIPHERBIRD_E_VERIFY'. */
  readonly statusName: string;
}
/** The path of the engine this package loads: CIPHERBIRD_LIBRARY, else the bundled one for this platform. */
export function libraryPath(): string;
/** The raw CIPHERBIRD_FEATURE_* bits of the engine. */
export function featureBits(): number;
/** The names of the EngineFeature families the engine was built with. */
export function features(): Array<keyof typeof EngineFeature>;
/** The CIPHERBIRD_FEATURE_* bits, by family. */
export const EngineFeature: {
  readonly classic: number; readonly blake3: number; readonly postQuantum: number; readonly openssl: number;
  readonly hybrid: number; readonly bls: number; readonly secp256k1: number; readonly p256: number;
  readonly stego: number; readonly mediaEntropy: number; readonly fips: number; readonly testHooks: number;
};
/** Warm the engine on a worker thread; the synchronous API never needs it. */
export function preload(): Promise<boolean>;
/** n bytes from the operating system CSPRNG. */
export function randomBytes(n: number): Buffer;
/**
 * n bytes (1 to 65536) made from physical noise measured during the call:
 * processor timing, health-tested, extracted and mixed with the system
 * generator, so never weaker than randomBytes. About 2 ms plus 1 ms per 32
 * bytes: use it for keys and seeds. Throws where the platform cannot measure
 * noise or the noise fails its tests.
 */
export function trueRandomBytes(n: number): Buffer;
/** Whether this platform can measure physical noise for trueRandomBytes. */
export function trueRandomAvailable(): boolean;

/** SHA-256 digest, 32 bytes. */
export function sha256(m: Bytes): Buffer;
/** SHA-512 digest, 64 bytes. */
export function sha512(m: Bytes): Buffer;
/** BLAKE2b-512 digest, 64 bytes; pass key for keyed mode. blake2bKeyed computes other output lengths. */
export function blake2b(m: Bytes, key?: Bytes | null): Buffer;
/** BLAKE3 digest of len bytes (default 32); longer lengths use the extendable output. */
export function blake3(m: Bytes, len?: number): Buffer;
/** Keyed BLAKE3 (a MAC) under an exactly 32-byte key; len bytes, default 32. */
export function blake3Keyed(m: Bytes, key: Bytes, len?: number): Buffer;
/** BLAKE3 key derivation: len bytes (default 32) from ikm under the context string. */
export function blake3DeriveKey(context: string, ikm: Bytes, len?: number): Buffer;
/** HMAC-SHA256, 32 bytes; the key must be at least 32 bytes. */
export function hmacSha256(m: Bytes, key: Bytes): Buffer;
/**
 * Checks an HMAC-SHA256 tag in constant time; false on a mismatch or malformed input, other failures throw
 * CipherBirdError.
 */
export function hmacSha256Verify(m: Bytes, mac: Bytes, key: Bytes): boolean;
/** HMAC-SHA512, 64 bytes. */
export function hmacSha512(m: Bytes, key: Bytes): Buffer;
/**
 * Checks an HMAC-SHA512 tag in constant time; false on a mismatch or malformed input, other failures throw
 * CipherBirdError.
 */
export function hmacSha512Verify(m: Bytes, mac: Bytes, key: Bytes): boolean;
/** HKDF-SHA256 extract and expand to outLen bytes (default 32). */
export function hkdfDerive(ikm: Bytes, opts?: { salt?: Bytes | null; info?: Bytes | null; outLen?: number }): Buffer;
/** HKDF-SHA256 extract: the 32-byte PRK of ikm under salt (the default salt when none is given). */
export function hkdfExtract(ikm: Bytes, salt?: Bytes | null): Buffer;
/** HKDF-SHA256 expand of prk under info to len bytes (default 32). */
export function hkdfExpand(prk: Bytes, info?: Bytes | null, len?: number): Buffer;
/**
 * Hashes a password with Argon2id into a PHC string ($argon2id$v=19$...); ops defaults to 2 and mem to 64 MiB (in
 * bytes).
 */
export function argon2idHashStr(password: Bytes, ops?: number, mem?: number): string;
/** Checks a password against a PHC string; false when it does not match or the string is malformed. */
export function argon2idVerifyStr(password: Bytes, phc: string): boolean;
/**
 * Argon2id key derivation: keyLen bytes (default 32) from password and salt; ops 2 and mem 64 MiB (in bytes) by
 * default.
 */
export function argon2idDerive(password: Bytes, salt: Bytes, keyLen?: number, ops?: number, mem?: number): Buffer;
/** Keccak-256 with the original Keccak padding (Ethereum), 32 bytes; not SHA3-256. */
export function keccak256(m: Bytes): Buffer;
/** RIPEMD-160, 20 bytes. */
export function ripemd160(m: Bytes): Buffer;
/** Constant-time comparison: true when a and b are equal, false otherwise. */
export function secureEqual(a: Bytes, b: Bytes): boolean;

/** A fresh random 32-byte symmetric key. */
export function symKeygen(): Buffer;
/**
 * XChaCha20-Poly1305 under a 32-byte key; returns nonce(24) | ciphertext | tag(16). aad is authenticated, not
 * encrypted.
 */
export function xchacha20Encrypt(pt: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
/** Opens xchacha20Encrypt output; throws CipherBirdError on a wrong key, a different aad or altered bytes. */
export function xchacha20Decrypt(ct: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
/** Whether AES-256-GCM is available on this CPU and build. */
export function aes256gcmAvailable(): boolean;
/** AES-256-GCM under a 32-byte key; returns nonce(12) | ciphertext | tag(16). */
export function aes256gcmEncrypt(pt: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
/** Opens aes256gcmEncrypt output; throws CipherBirdError on a wrong key, a different aad or altered bytes. */
export function aes256gcmDecrypt(ct: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
/**
 * Key-committing AEAD under a 32-byte key: commitment(32) | nonce | ciphertext | tag, binding the ciphertext to one
 * key and aad.
 */
export function committingEncrypt(pt: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
/** Opens committingEncrypt output; fails closed with CipherBirdError on a commitment or tag mismatch. */
export function committingDecrypt(ct: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
/** Starts a SecretStream encryptor under a 32-byte key; release it with streamEncFree. */
export function streamEncryptorCreate(key: Bytes): Handle;
/** The 24-byte stream header the decryptor needs. */
export function streamEncHeader(h: Handle): Buffer;
/** Encrypts one chunk; tag 0 (default) marks a message, 3 the final chunk. */
export function streamEncPush(h: Handle, pt: Bytes, tag?: number): Buffer;
/** Releases an encryptor handle. */
export function streamEncFree(h: Handle): void;
/** Starts a SecretStream decryptor from a 32-byte key and the 24-byte header; release it with streamDecFree. */
export function streamDecryptorCreate(key: Bytes, header: Bytes): Handle;
/** Decrypts the next chunk and returns it with its tag; throws CipherBirdError on an altered or misordered chunk. */
export function streamDecPull(h: Handle, ct: Bytes): { plaintext: Buffer; tag: number };
/** Releases a decryptor handle. */
export function streamDecFree(h: Handle): void;
/** SecretStream over a list of chunks; the last chunk carries the FINAL tag. */
export function streamEncrypt(key: Bytes, chunks: Bytes[]): { header: Buffer; chunks: Buffer[] };
/**
 * Opens the chunks streamEncrypt produced, in order; throws CipherBirdError on an altered chunk. It does not check
 * that the last chunk carried the FINAL tag.
 */
export function streamDecrypt(key: Bytes, header: Bytes, chunks: Bytes[]): Buffer[];

/** A fresh Ed25519 pair: 32-byte public key, 64-byte secret key (seed and public key). */
export function ed25519Keygen(): KeyPair;
/** The Ed25519 pair of a 32-byte seed (deterministic). */
export function ed25519KeygenFromSeed(seed: Bytes): KeyPair;
/** A 64-byte detached Ed25519 signature. */
export function ed25519Sign(m: Bytes, sk: Bytes): Buffer;
/**
 * Checks a detached Ed25519 signature; false on a bad signature or a key that is not 32 bytes, other failures throw
 * CipherBirdError.
 */
export function ed25519Verify(m: Bytes, sig: Bytes, pk: Bytes): boolean;
/** A fresh X25519 key agreement pair, 32 bytes each. */
export function x25519Keygen(): KeyPair;
/** The 32-byte X25519 shared secret of a secret key and a peer public key. */
export function x25519SharedSecret(sk: Bytes, pk: Bytes): Buffer;
/** A fresh X25519 pair for boxEncrypt and sealedboxEncrypt. */
export function boxKeygen(): KeyPair;
/** Authenticated public-key encryption from sender to recipient (libsodium box). */
export function boxEncrypt(pt: Bytes, recipientPub: Bytes, senderSec: Bytes): Buffer;
/**
 * Opens boxEncrypt output with the sender public key and the recipient secret key; throws CipherBirdError on failure.
 */
export function boxDecrypt(ct: Bytes, senderPub: Bytes, recipientSec: Bytes): Buffer;
/** Anonymous-sender encryption to a recipient public key (libsodium sealed box). */
export function sealedboxEncrypt(pt: Bytes, recipientPub: Bytes): Buffer;
/** Opens sealedboxEncrypt output with the recipient key pair; throws CipherBirdError on failure. */
export function sealedboxDecrypt(ct: Bytes, recipientPub: Bytes, recipientSec: Bytes): Buffer;
/** A fresh secp256k1 pair: 32-byte secret key, 65-byte uncompressed public key (0x04 | X | Y). */
export function secp256k1Keygen(): KeyPair;
/** The public key of a 32-byte secret key: 33 bytes when compressed, else 65 bytes uncompressed. */
export function secp256k1Pubkey(sk: Bytes, compressed?: boolean): Buffer;
/** Signs a 32-byte digest (RFC 6979 nonce, low-S): 65 bytes, r(32) | s(32) | recovery id(1). */
export function secp256k1Sign(digest32: Bytes, sk: Bytes): Buffer;
/**
 * Checks a 64-byte r | s signature over a 32-byte digest under a 33- or 65-byte public key, low-S enforced; false on
 * a bad signature or a malformed key.
 */
export function secp256k1Verify(digest32: Bytes, sig: Bytes, pk: Bytes): boolean;
/**
 * The 65-byte uncompressed public key recovered from a 32-byte digest and a 65-byte recoverable signature (Ethereum
 * ecrecover).
 */
export function secp256k1Recover(digest32: Bytes, sig65: Bytes): Buffer;
/** Whether the engine carries P-256 (the trimmed mobile and web engines do not). */
export function p256Available(): boolean;
/** Whether p256Sign derives its nonce from the key and the message (RFC 6979). */
export function p256DeterministicNonces(): boolean;
/** A fresh P-256 pair: secret key 32 bytes, public key 65 bytes (0x04 || X || Y). */
export function p256GenerateKey(): KeyPair;
/**
 * The 65-byte public key of a 32-byte secret key; throws CipherBirdError for another length or a scalar outside
 * 1..n-1.
 */
export function p256PublicKey(sk: Bytes): Buffer;
/** ECDSA over SHA-256(message): the raw 64-byte r || s of JWS ES256. */
export function p256Sign(sk: Bytes, message: Bytes | null): Buffer;
/** True only for a canonical 64-byte signature under a 65-byte public key on the curve; both halves of the s range are accepted. */
export function p256Verify(pk: Bytes, message: Bytes | null, signature: Bytes): boolean;
/** Strict import of an unencrypted PKCS#8 P-256 private key, DER. */
export function p256PrivateKeyFromPkcs8(der: Bytes): KeyPair;
/** The same on one PEM block labelled PRIVATE KEY (an Apple .p8 file). */
export function p256PrivateKeyFromPem(pem: Bytes | string): KeyPair;

/** ML-KEM level: 0 = 512, 1 = 768, 2 = 1024. */
export function mlKemKeygen(level?: number): KeyPair;
/** Encapsulates to an ML-KEM public key at level (default 1, ML-KEM-768); the shared secret is 32 bytes. */
export function mlKemEncapsulate(pk: Bytes, level?: number): Encapsulation;
/** The 32-byte shared secret of an ML-KEM ciphertext under the secret key at level (default 1). */
export function mlKemDecapsulate(ct: Bytes, sk: Bytes, level?: number): Buffer;
/** ML-DSA level: 0 = 44, 1 = 65, 2 = 87. */
export function mlDsaKeygen(level?: number): KeyPair;
/** An ML-DSA signature at level (default 1, ML-DSA-65). */
export function mlDsaSign(m: Bytes, sk: Bytes, level?: number): Buffer;
/** Checks an ML-DSA signature at level (default 1); false on a bad signature or malformed input. */
export function mlDsaVerify(m: Bytes, sig: Bytes, pk: Bytes, level?: number): boolean;
/** SLH-DSA level 0..5 and hash family 0 = SHA2, 1 = SHAKE. */
export function slhDsaKeygen(level?: number, hashFamily?: number): KeyPair;
/** An SLH-DSA signature at level and hashFamily (defaults 0 and 0, SLH-DSA-SHA2-128s). */
export function slhDsaSign(m: Bytes, sk: Bytes, level?: number, hashFamily?: number): Buffer;
/** Checks an SLH-DSA signature at level and hashFamily; false on a bad signature or malformed input. */
export function slhDsaVerify(m: Bytes, sig: Bytes, pk: Bytes, level?: number, hashFamily?: number): boolean;
/**
 * A fresh X25519 + ML-KEM-768 hybrid KEM pair; keys are the X25519 part (32 bytes) followed by the ML-KEM part. Not
 * X-Wing.
 */
export function hybridKemKeygen(): KeyPair;
/** Encapsulates to a hybrid KEM public key; the shared secret is 32 bytes. */
export function hybridKemEncapsulate(pk: Bytes): Encapsulation;
/** The 32-byte shared secret of a hybrid KEM ciphertext. */
export function hybridKemDecapsulate(ct: Bytes, sk: Bytes): Buffer;
/**
 * A fresh X25519 + sntrup761 hybrid KEM pair (a second lattice family); keys are the X25519 part (32 bytes) followed
 * by the sntrup761 part.
 */
export function sntrupX25519Keygen(): KeyPair;
/** Encapsulates to an X25519 + sntrup761 public key; the shared secret is 32 bytes. */
export function sntrupX25519Encapsulate(pk: Bytes): Encapsulation;
/** The 32-byte shared secret of an X25519 + sntrup761 ciphertext. */
export function sntrupX25519Decapsulate(ct: Bytes, sk: Bytes): Buffer;
/** A fresh Ed25519 + ML-DSA-65 hybrid signature pair: 1984-byte public key, 4096-byte secret key. */
export function hybridSigKeygen(): KeyPair;
/** A 3373-byte hybrid signature, the Ed25519 part followed by the ML-DSA-65 part. */
export function hybridSigSign(m: Bytes, sk: Bytes): Buffer;
/** Checks both halves of a hybrid signature; false on a bad signature or malformed input. */
export function hybridSigVerify(m: Bytes, sig: Bytes, pk: Bytes): boolean;
/** A fresh BLS12-381 pair: 32-byte secret key, 48-byte public key. */
export function blsKeygen(): KeyPair;
/** The BLS pair of at least 32 bytes of input keying material (deterministic); RangeError for shorter ikm. */
export function blsKeygenFromIkm(ikm: Bytes): KeyPair;
/** A 96-byte compressed G2 BLS signature. */
export function blsSign(m: Bytes, sk: Bytes): Buffer;
/** Checks a BLS signature; false on a bad signature or malformed input. */
export function blsVerify(m: Bytes, sig: Bytes, pk: Bytes): boolean;
/** Aggregates 96-byte BLS signatures into one. */
export function blsAggregate(sigs: Bytes[]): Buffer;
/** Checks an aggregate signature over msgs[i] signed under pks[i]; false when it does not verify. */
export function blsAggregateVerify(msgs: Bytes[], pks: Bytes[], agg: Bytes): boolean;

/** X-Wing (ML-KEM-768 + X25519): public key 1216 bytes, secret key the 32-byte seed. */
export const XWing: {
  /** A fresh X-Wing pair. */
  keygen(): KeyPair;
  /** The pair a 32-byte seed expands to; RangeError for any other length. */
  keypairFromSeed(seed: Bytes): KeyPair;
  /** Encapsulates to a 1216-byte public key: a 1120-byte ciphertext and a 32-byte shared secret. */
  encapsulate(publicKey: Bytes): Encapsulation;
  /** The 32-byte shared secret of a 1120-byte ciphertext under the 32-byte secret key. */
  decapsulate(ciphertext: Bytes, secretKey: Bytes): Buffer;
};
/** XWing.keygen as a flat function. */
export function xwingKeygen(): KeyPair;
/** XWing.keypairFromSeed as a flat function. */
export function xwingKeypairFromSeed(seed: Bytes): KeyPair;
/** XWing.encapsulate as a flat function. */
export function xwingEncapsulate(publicKey: Bytes): Encapsulation;
/** XWing.decapsulate as a flat function. */
export function xwingDecapsulate(ciphertext: Bytes, secretKey: Bytes): Buffer;

/**
 * A new keyring holding a fresh random 32-byte master key, unlocked and with no slots; release it with keyringFree.
 */
export function keyringCreate(): Handle;
/** Adds a slot opened by a device factor key of at least 32 bytes; false when the factor is refused. */
export function keyringAddDeviceSlot(kr: Handle, factor: Bytes): boolean;
/**
 * Adds an Argon2id passphrase slot; kdf is KdfPreset.Interactive (default) or Sensitive, and WithoutArgon2 is refused
 * with false.
 */
export function keyringAddPassphraseSlot(kr: Handle, passphrase: Bytes, kdf?: number): boolean;
/** The number of slots. */
export function keyringSlotCount(kr: Handle): number;
/** The envelope blob to store; it holds no plaintext key. */
export function keyringSerialise(kr: Handle): Buffer;
/** Parses a stored envelope into a new, locked keyring handle. */
export function keyringDeserialise(blob: Bytes): Handle;
/** Unlocks with a device factor and returns the 32-byte master key; throws CipherBirdError when no slot opens. */
export function keyringUnlockWithDevice(kr: Handle, factor: Bytes): Buffer;
/** Unlocks with a passphrase and returns the 32-byte master key; throws CipherBirdError when no slot opens. */
export function keyringUnlockWithPassphrase(kr: Handle, passphrase: Bytes): Buffer;
/** Revokes the slot at index; false for a bad index. Removing the last slot makes the master key unrecoverable. */
export function keyringRemoveSlot(kr: Handle, index: number): boolean;
/** Releases a keyring handle. */
export function keyringFree(kr: Handle): void;
/** The slot types keyringSlotType reports. */
export const KeyringSlotType: { readonly passphrase: 0; readonly device: 1; readonly hardware: 2 };
/** Add a hardware slot named by keyId; returns the fresh 32-byte factor for the platform key module to wrap. */
export function keyringAddHardwareSlot(kr: Handle, keyId: Bytes): Buffer;
/** Stores the module-wrapped factor (1 to 4096 bytes) of the hardware slot at index; false when refused. */
export function keyringSetHardwareBlob(kr: Handle, index: number, blob: Bytes): boolean;
/** The KeyringSlotType of the slot at index; -1 for a bad index. */
export function keyringSlotType(kr: Handle, index: number): number;
/** The key id and the module-wrapped factor of the hardware slot at index. */
export function keyringHardwareSlot(kr: Handle, index: number): { keyId: Buffer; blob: Buffer };
/** Unlocks the hardware slot at index with the factor the module unwrapped; returns the 32-byte master key. */
export function keyringUnlockWithHardware(kr: Handle, index: number, factor: Bytes): Buffer;

/**
 * A vault over a master key of at least 32 bytes and a KdfPreset (default Interactive); release it with vaultFree.
 */
export function vaultCreate(masterKey: Bytes, kdf?: number): Handle;
/** A vault keyed by a media entropy handle (the file is the key) and a KdfPreset (default Interactive). */
export function vaultFromEntropy(h: Handle, kdf?: number): Handle;
/** The vault's Ed25519 public key, which verifies its packets. */
export function vaultPublicKey(v: Handle): Buffer;
/**
 * Seals plaintext through the vault pipeline (KDF, BLAKE2b, XChaCha20-Poly1305, Ed25519 signature); aad is
 * authenticated.
 */
export function vaultSeal(v: Handle, pt: Bytes, aad?: string): Packet;
/** Opens a packet of this vault with the same aad; throws CipherBirdError on any mismatch. */
export function vaultOpen(v: Handle, pkt: Packet, aad?: string): Buffer;
/** vaultSeal with a second factor: boost is an entropy handle (a media file) that must also be present to open. */
export function vaultSealBoosted(v: Handle, pt: Bytes, aad: string, boost: Handle): Packet;
/** Opens a vaultSealBoosted packet with the same aad and entropy boost. */
export function vaultOpenBoosted(v: Handle, pkt: Packet, aad: string, boost: Handle): Buffer;
/** Releases a vault handle. */
export function vaultFree(v: Handle): void;
/** A packet as flat bytes. */
export function packetSerialise(pkt: Packet): Buffer;
/** A packet from packetSerialise bytes. */
export function packetDeserialise(data: Bytes): Packet;
/** A fresh asymmetric vault bundle: an X25519 box pair and an Ed25519 signing pair. */
export function asymBundleGenerate(): AsymBundle;
/** Encrypts for recipientBoxPub and signs with the sender bundle. */
export function asymVaultSeal(sender: AsymBundle, recipientBoxPub: Bytes, pt: Bytes, aad?: string): Packet;
/**
 * Verifies the signature against senderSignPub, then decrypts with the recipient bundle; throws CipherBirdError on
 * failure.
 */
export function asymVaultOpen(pkt: Packet, recipient: AsymBundle, senderSignPub: Bytes, aad?: string): Buffer;
/**
 * MolecularVault under a passphrase: XChaCha20-Poly1305 over AES-256-GCM-SIV inside a key-committing layer, keyed by
 * Argon2id. ops and mem 0 (the defaults) select the Sensitive preset.
 */
export function molecularSeal(pt: Bytes, passphrase: Bytes, aad?: Bytes | null, ops?: number, mem?: number): Buffer;
/** Opens a passphrase MolecularVault envelope; aad must match exactly, and any failure throws CipherBirdError. */
export function molecularOpen(env: Bytes, passphrase: Bytes, aad?: Bytes | null): Buffer;
/** MolecularVault under a 32-byte full-entropy master key, such as a KEM shared secret. */
export function molecularSealWithKey(pt: Bytes, masterKey: Bytes, aad?: Bytes | null): Buffer;
/** Opens a molecularSealWithKey envelope; throws CipherBirdError on any mismatch. */
export function molecularOpenWithKey(env: Bytes, masterKey: Bytes, aad?: Bytes | null): Buffer;

/**
 * Harvests entropy from a media file in LavaRand mode: system entropy is mixed in, so every call yields different
 * keys. Release it with entropyFree.
 */
export function entropyFromFile(path: string): Handle;
/** Harvests entropy from a media file deterministically: the same file always yields the same keys. */
export function entropyFromFileDeterministic(path: string): Handle;
/** entropyFromFile over several files combined. */
export function entropyFromFiles(paths: string[]): Handle;
/** entropyFromFileDeterministic over several files combined. */
export function entropyFromFilesDeterministic(paths: string[]): Handle;
/**
 * A harvest policy: deterministic skips the system-entropy mix (default false), minBitsPerByte is the min-entropy
 * floor (default 1.0, 0 accepts anything) and requireRct refuses input that fails the repetition-count test (default
 * true).
 */
export interface EntropyPolicy { deterministic?: boolean; minBitsPerByte?: number; requireRct?: boolean; }
/** Harvest under a policy: refused below minBitsPerByte of min-entropy (0 accepts any file) and, with requireRct, on a failed repetition-count test. */
export function entropyFromFileWithPolicy(path: string, policy?: EntropyPolicy): Handle;
/** entropyFromFileWithPolicy over bytes held in memory; release the handle with entropyFree. extension is ignored. */
export function entropyFromBytes(bytes: Bytes, policy?: EntropyPolicy & { extension?: string }): Handle;
/** All six domain-separated keys of an entropy source. */
export function entropyDeriveAll(h: Handle): DerivedKeys;
/** The source's 32-byte symmetric key. */
export function entropySymmetricKey(h: Handle): Buffer;
/** The 64-byte raw mixed entropy. */
export function entropyRaw(h: Handle): Buffer;
/** The 32-byte boost key of the two-factor vault. */
export function entropyBoost(h: Handle): Buffer;
/** What the source read: path, size, chunks and estimated entropy bits. */
export function entropyInfo(h: Handle): EntropyInfo;
/** Mixes fresh system entropy into the source, for long-lived handles. */
export function entropyRefresh(h: Handle): void;
/** An asymmetric vault bundle derived from the source. */
export function entropyAsymBundle(h: Handle): AsymBundle;
/** Releases an entropy handle. */
export function entropyFree(h: Handle): void;
/**
 * A 32-byte key from a media file in LavaRand mode: system entropy is mixed in, so the key differs on every call. Use
 * the deterministic entropy path to reproduce a key.
 */
export function keyFromFile(path: string): Buffer;
/** keyFromFile over bytes held in memory; the key also differs on every call. */
export function keyFromBytes(bytes: Bytes): Buffer;
/**
 * Seals plaintext with a vault keyed deterministically by a media file, so openFromFile with the same file opens it.
 */
export function sealFromFile(path: string, plaintext: string, aad?: string): Packet;
/** Opens a sealFromFile packet with the same file and aad. */
export function openFromFile(path: string, pkt: Packet, aad?: string): Buffer;
/** sealFromFile with the key media held in memory. */
export function sealWithBytes(bytes: Bytes, plaintext: string, aad?: string): Packet;
/** openFromFile with the key media held in memory. */
export function openWithBytes(bytes: Bytes, pkt: Packet, aad?: string): Buffer;

/** The SP 800-90B verdict with every number behind it. */
export interface HealthReport {
  /**
   * Min-entropy in bits per byte: the overall estimate (0 to 8), the most-common-value and Markov estimates, and the
   * floor the cutoffs were calibrated against.
   */
  minEntropyPerByte: number; mcvBitsPerByte: number; markovBitsPerByte: number; floorBitsPerByte: number;
  /**
   * The sample size in bytes, the longest run against the repetition-count cutoff, and the largest window count
   * against the adaptive-proportion cutoff and window.
   */
  sampleBytes: number; longestRun: number; rctCutoff: number; maxWindowCount: number; aptCutoff: number; aptWindow: number;
  /** Whether the repetition-count and adaptive-proportion tests passed. */
  rctPassed: boolean; aptPassed: boolean;
  /** One line per signal, written by the engine. */
  summary: string;
  /** True when both tests passed. */
  readonly healthy: boolean;
}
/**
 * The SP 800-90B health report of a file, sampling up to maxBytes (default 1 MiB) against floorBitsPerByte (default
 * 1.0).
 */
export function assessFileHealth(path: string, maxBytes?: number, floorBitsPerByte?: number): HealthReport;
/** assessFileHealth over bytes held in memory. */
export function assessHealthOf(bytes: Bytes, maxBytes?: number, floorBitsPerByte?: number): HealthReport;

/** What one LiveEntropy.feed did. */
export interface LiveFeedReport {
  /**
   * Whether the chunk was credited, the bits it earned, the running total, whether the generator is seeded, and the
   * chunk's min-entropy per byte.
   */
  accepted: boolean; creditedBits: number; creditedBitsTotal: number; ready: boolean; minEntropyPerByte: number;
  /**
   * The longest run against the repetition-count cutoff, and whether the repetition-count and adaptive-proportion
   * tests passed.
   */
  longestRun: number; rctCutoff: number; rctPassed: boolean; aptPassed: boolean;
  /** Why the chunk was not credited; empty when it was. */
  reason: string;
}
/** Where a LiveEntropy source stands (LiveEntropy.status). */
export interface LiveStatus {
  /** Chunks fed, accepted and rejected, bytes fed, and reseeds so far. */
  chunksFed: number; chunksAccepted: number; chunksRejected: number; bytesFed: number; reseeds: number;
  /**
   * Credit in bits: in total, since the last reseed, and needed before the first seed; ready once the generator is
   * seeded.
   */
  creditedBitsTotal: number; creditedBitsSinceReseed: number; minCreditedBits: number; ready: boolean;
  /**
   * The last chunk's min-entropy per byte, longest run and repetition-count cutoff, and why it was not credited
   * (empty when it was).
   */
  lastMinEntropyPerByte: number; lastLongestRun: number; lastRctCutoff: number; lastReason: string;
}
/** A continuous entropy source fed by a live stream; generate() throws until the first seed is earned. */
export class LiveEntropy {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /**
   * Assesses, mixes and, when the policy allows, credits one chunk from logical source sourceId (default 0); chunks
   * under 1024 bytes are mixed but never credited.
   */
  feed(chunk: Bytes, sourceId?: number): LiveFeedReport;
  /** Draws n bytes (at most 65536); throws until the first seed is earned. */
  generate(n: number): Buffer;
  /** Counters, credit and the last verdict. */
  status(): LiveStatus;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/**
 * A LiveEntropy policy: the minBitsPerByte floor (default 1.0), requireRct (default true) and minCreditedBits before
 * the first seed (default 256).
 */
export interface LivePolicy { minBitsPerByte?: number; requireRct?: boolean; minCreditedBits?: number; }
/** A new LiveEntropy source under policy; close() it when done. */
export function liveEntropy(policy?: LivePolicy): LiveEntropy;

/** HMAC-DRBG (SP 800-90A). */
export class Drbg {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Generates n bytes (at most 65536), optionally mixing additional input into this call. */
  generate(n: number, additional?: Bytes | null): Buffer;
  /** Reseeds with fresh entropy (at least 32 bytes) and optional additional input. */
  reseed(entropy: Bytes, additional?: Bytes | null): void;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/** Fortuna-style entropy pool. */
export class Fortuna {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Adds an entropy event from logical source sourceId (0 to 255); distinct sources need distinct ids. */
  addEntropy(sourceId: number, data: Bytes): void;
  /** Generates n bytes; throws until the pool has reseeded at least once. */
  generate(n: number): Buffer;
  /** Forces a reseed now. */
  reseed(): void;
  /** The number of reseeds so far; 0 means never seeded. */
  reseedCount(): number;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/** Random number sources: the operating system CSPRNG and the stateful generators. */
export const Rng: {
  /** n bytes from the operating system CSPRNG: the right default. */
  bytes(n: number): Buffer;
  /** n bytes made from physical noise measured during the call (trueRandomBytes). */
  trueBytes(n: number): Buffer;
  /** Whether this platform can measure physical noise for trueBytes. */
  trueAvailable(): boolean;
  /**
   * An HMAC-DRBG instantiated from at least 32 bytes of entropy, with an optional nonce and personalization string.
   */
  drbg(entropy: Bytes, opts?: { nonce?: Bytes | null; personalization?: Bytes | null }): Drbg;
  /** A new, unseeded Fortuna pool. */
  fortuna(): Fortuna;
  /** A LiveEntropy source fed by a live stream (liveEntropy). */
  live(policy?: LivePolicy): LiveEntropy;
};

/** The media container names the steganography and media entropy functions understand. */
export type MediaFormatName = 'ppmImage' | 'wavAudio' | 'crvfVideo' | 'bmpImage' | 'pngImage' | 'flacAudio' | 'aviVideo'
  | 'gifImage' | 'jpegImage' | 'mp3Audio' | 'mp4Video' | 'unknown';
/** A media format by name ('pngImage'), by wire value, or as a bare extension ('png'). */
export type MediaFormatRef = MediaFormatName | number | string;
/**
 * Media formats both ways, wire value to name and name to wire value (ppmImage 0 to mp4Video 10, unknown 255), with
 * helpers.
 */
export const MediaFormat: { [value: number]: MediaFormatName } & { [name in MediaFormatName]: number } & {
  /** The file extension of each format name (jpegImage is 'jpg', unknown 'bin'). */
  extensions: { [name in MediaFormatName]: string };
  /** The extension of a format given by name, wire value or extension; TypeError for an unknown name. */
  extensionOf(format: MediaFormatRef): string;
  /** The wire value the engine's byte functions take; 255 for an unknown format. */
  wireValueOf(format: MediaFormatRef): number;
};
/** A structural inspection of a media file (StegoAdvanced.inspect). */
export interface FileInspection {
  /**
   * Whether the whole file parses, the format detected from its content, whether that matches the extension, width
   * and height (0 when absent or unparsed), the file size and a detail note.
   */
  parses: boolean; format: MediaFormatName; extensionMatches: boolean; width: number; height: number; fileSize: number; detail: string;
}
/** A heuristic hidden-data probe (StegoAdvanced.detectHidden); only cipherbirdPayload is conclusive. */
export interface HiddenDataReport {
  /**
   * cipherbirdPayload is true when an unkeyed CipherBird payload was recovered; the LSB chi-square statistic and the
   * 0 to 1 embedding likelihood are heuristics that never prove absence; then the samples analysed and a note on the
   * limits.
   */
  cipherbirdPayload: boolean; lsbChiSquare: number; lsbEmbeddingLikelihood: number; samplesAnalysed: number; note: string;
}
/** Hides payload in a cover file and writes the carrier to outputPath; the format comes from the extension. */
export function stegoEmbed(coverPath: string, payload: Bytes, outputPath: string): void;
/** The payload hidden in a carrier file. */
export function stegoExtract(stegoPath: string): Buffer;
/**
 * The largest payload stegoEmbed accepts for a cover file, in bytes; 0 for an unsupported or malformed file, and an
 * unreadable file throws CipherBirdError.
 */
export function stegoCapacity(coverPath: string): number;
/** Keyed and encrypted steganography and carrier forensics, on files. */
export const StegoAdvanced: {
  /**
   * Embeds under a key that whitens the stream (and permutes the slots of a .ppm cover); the same key is needed to
   * extract.
   */
  embedKeyed(coverPath: string, payload: Bytes, outputPath: string, key: Bytes): void;
  /** Extracts a keyed payload; throws CipherBirdError on the wrong key. */
  extractKeyed(stegoPath: string, key: Bytes): Buffer;
  /** Seals plaintext with XChaCha20-Poly1305 under masterKey, then hides it: the default choice. */
  embedEncrypted(coverPath: string, plaintext: Bytes, outputPath: string, masterKey: Bytes): void;
  /** Extracts and decrypts; fails closed with CipherBirdError on a wrong key or an altered carrier. */
  extractDecrypt(stegoPath: string, masterKey: Bytes): Buffer;
  /** The structural validity and true format of a file, read from its content. */
  inspect(path: string): FileInspection;
  /** A heuristic hidden-data probe of a file. */
  detectHidden(path: string): HiddenDataReport;
  /**
   * A 32-byte BLAKE2b digest of the whole file, for reference-based tamper detection: store it, recompute later and
   * compare with secureEqual.
   */
  contentDigest(path: string): Buffer;
};
/**
 * Embeds payload into cover bytes of the given format and returns the carrier; nothing reaches the disk. A GIF cover
 * yields a PNG carrier and a FLAC cover a WAV one.
 */
export function stegoEmbedBytes(cover: Bytes, format: MediaFormatRef, payload: Bytes): Buffer;
/** The payload hidden in carrier bytes. */
export function stegoExtractBytes(stego: Bytes, format: MediaFormatRef): Buffer;
/** The payload capacity of cover bytes; 0 for an unsupported or malformed cover. */
export function stegoCapacityOf(cover: Bytes, format: MediaFormatRef): number;
/** StegoAdvanced.inspect on bytes. */
export function stegoInspectBytes(bytes: Bytes, format: MediaFormatRef): FileInspection;
/** StegoAdvanced.detectHidden on bytes. */
export function stegoDetectHiddenBytes(bytes: Bytes, format: MediaFormatRef): HiddenDataReport;
/** StegoAdvanced.contentDigest on bytes; format is only validated. */
export function stegoContentDigestOf(bytes: Bytes, format: MediaFormatRef): Buffer;
/** StegoAdvanced.embedKeyed on bytes; returns the carrier. */
export function stegoEmbedKeyedBytes(cover: Bytes, format: MediaFormatRef, payload: Bytes, key: Bytes): Buffer;
/** StegoAdvanced.extractKeyed on bytes. */
export function stegoExtractKeyedBytes(stego: Bytes, format: MediaFormatRef, key: Bytes): Buffer;
/** StegoAdvanced.embedEncrypted on bytes; returns the carrier. */
export function stegoEmbedEncryptedBytes(cover: Bytes, format: MediaFormatRef, plaintext: Bytes, masterKey: Bytes): Buffer;
/** StegoAdvanced.extractDecrypt on bytes. */
export function stegoExtractDecryptBytes(stego: Bytes, format: MediaFormatRef, masterKey: Bytes): Buffer;

/** Forward error correction schemes for Composed.fecEncode and Recipe.withFec. */
export const FecScheme: { readonly none: 0; readonly repetition3: 1; readonly repetition5: 2; readonly hamming74: 3 };
/** Composed seals that join keys, encryption and steganography, and forward error correction, on files. */
export const Composed: {
  /** FEC-encodes data under a FecScheme value, before embedding in a carrier that may degrade in transit. */
  fecEncode(data: Bytes, scheme: number): Buffer;
  /**
   * Decodes originalLength bytes. Past the scheme's bound it returns wrong bytes without an error, so authenticate
   * the payload inside.
   */
  fecDecode(data: Bytes, scheme: number, originalLength: number): Buffer;
  /**
   * Seals plaintext under a key derived from a key-media file and hides it in a separate cover; both files are needed
   * to open.
   */
  physicalSeal(o: { keyMediaPath: string; plaintext: Bytes; coverPath: string; outputPath: string; aad?: Bytes | null }): void;
  /** Recovers a physicalSeal message with the same key-media file. */
  physicalOpen(o: { keyMediaPath: string; stegoPath: string; aad?: Bytes | null }): Buffer;
  /** Two factors: seals under OPRF(oprfSecretSeed, reference image) and hides the result in the cover. */
  imageFactorSeal(o: { oprfSecretSeed: Bytes; referenceImagePath: string; plaintext: Bytes; coverPath: string; outputPath: string; aad?: Bytes | null }): void;
  /**
   * Recovers an imageFactorSeal message; throws CipherBirdError on a wrong secret, a wrong image or an altered
   * carrier.
   */
  imageFactorOpen(o: { oprfSecretSeed: Bytes; referenceImagePath: string; stegoPath: string; aad?: Bytes | null }): Buffer;
  /**
   * Seals to an HPKE (X25519) public key and hides the ciphertext; returns enc, which travels alongside the carrier.
   */
  hpkeStegoSeal(o: { recipientPublic: Bytes; plaintext: Bytes; coverPath: string; outputPath: string; aad?: Bytes | null; info?: Bytes | null }): Buffer;
  /** Opens an hpkeStegoSeal carrier with the recipient secret key and enc. */
  hpkeStegoOpen(o: { recipientSecret: Bytes; enc: Bytes; stegoPath: string; aad?: Bytes | null; info?: Bytes | null }): Buffer;
};
/** Composed.physicalSeal on bytes; returns the carrier. keyMediaFormat is ignored. */
export function physicalSealBytes(o: { keyMedia: Bytes; keyMediaFormat?: MediaFormatRef; plaintext: Bytes; cover: Bytes; coverFormat: MediaFormatRef; aad?: Bytes | null }): Buffer;
/** Composed.physicalOpen on bytes. keyMediaFormat is ignored. */
export function physicalOpenBytes(o: { keyMedia: Bytes; keyMediaFormat?: MediaFormatRef; stego: Bytes; stegoFormat: MediaFormatRef; aad?: Bytes | null }): Buffer;
/** Composed.hpkeStegoSeal on bytes; returns enc and the carrier. */
export function hpkeStegoSealBytes(o: { recipientPublic: Bytes; plaintext: Bytes; cover: Bytes; coverFormat: MediaFormatRef; aad?: Bytes | null; info?: Bytes | null }): { enc: Buffer; carrier: Buffer };
/** Composed.hpkeStegoOpen on bytes. */
export function hpkeStegoOpenBytes(o: { recipientSecret: Bytes; enc: Bytes; stego: Bytes; stegoFormat: MediaFormatRef; aad?: Bytes | null; info?: Bytes | null }): Buffer;
/** Composed.imageFactorSeal on bytes; returns the carrier. referenceFormat is ignored. */
export function imageFactorSealBytes(o: { oprfSecretSeed: Bytes; referenceImage: Bytes; referenceFormat?: MediaFormatRef; plaintext: Bytes; cover: Bytes; coverFormat: MediaFormatRef; aad?: Bytes | null }): Buffer;
/** Composed.imageFactorOpen on bytes. referenceFormat is ignored. */
export function imageFactorOpenBytes(o: { oprfSecretSeed: Bytes; referenceImage: Bytes; referenceFormat?: MediaFormatRef; stego: Bytes; stegoFormat: MediaFormatRef; aad?: Bytes | null }): Buffer;
/** Scratch files in a private temporary directory, wiped on dispose(). */
export class MediaScratch {
  /** Writes bytes to a fresh file with this extension and returns its path. */
  put(extension: string, bytes: Bytes): string;
  /** A fresh path with this extension for the engine to write to. */
  reserve(extension: string): string;
  /** Reads the file back, overwrites it with zeros and removes it. */
  take(path: string): Buffer;
  /** Overwrites and removes every file, then the directory. */
  dispose(): void;
}

/**
 * Post-quantum seal: encapsulates to an X25519 + ML-KEM-768 hybrid public key, then MolecularVault-seals under the
 * shared secret; the envelope carries the KEM ciphertext.
 */
export function suiteSealPq(pt: Bytes, recipientKemPublic: Bytes, aad?: Bytes | null): Buffer;
/** suiteSealPq with the X25519 + sntrup761 hybrid KEM. */
export function suiteSealPqSntrup(pt: Bytes, recipientKemPublic: Bytes, aad?: Bytes | null): Buffer;
/** Opens either suiteSealPq envelope, reading the KEM from it; throws CipherBirdError on any failure. */
export function suiteOpenPq(env: Bytes, recipientKemSecret: Bytes, aad?: Bytes | null): Buffer;
/** suiteSealPq plus an Ed25519 + ML-DSA-65 signature from a hybridSigKeygen secret key. */
export function suiteSealSignedPq(pt: Bytes, recipientKemPublic: Bytes, signerSigSecret: Bytes, aad?: Bytes | null): Buffer;
/** suiteSealSignedPq with the X25519 + sntrup761 hybrid KEM. */
export function suiteSealSignedPqSntrup(pt: Bytes, recipientKemPublic: Bytes, signerSigSecret: Bytes, aad?: Bytes | null): Buffer;
/** Opens a signed envelope and returns the plaintext only when the signature verifies under signerSigPublic. */
export function suiteOpenSignedPq(env: Bytes, recipientKemSecret: Bytes, signerSigPublic: Bytes, aad?: Bytes | null): Buffer;
/** Seals under a master derived deterministically from a media file: the file is the key. */
export function suiteSealWithFile(pt: Bytes, path: string, aad?: Bytes | null): Buffer;
/** Opens a suiteSealWithFile envelope with the same file. */
export function suiteOpenWithFile(env: Bytes, path: string, aad?: Bytes | null): Buffer;
/** suiteSealWithFile with the key media as bytes: the same bytes as a file derive the same master. */
export function suiteSealWithMedia(pt: Bytes, keyMedia: Bytes, aad?: Bytes | null): Buffer;
/** suiteOpenWithFile with the key media as bytes. */
export function suiteOpenWithMedia(env: Bytes, keyMedia: Bytes, aad?: Bytes | null): Buffer;
/** Seals under the master key a keyring device slot unlocks with factorKey. */
export function suiteSealWithKeyringDevice(pt: Bytes, kr: Handle, factorKey: Bytes, aad?: Bytes | null): Buffer;
/** Opens a suiteSealWithKeyringDevice envelope. */
export function suiteOpenWithKeyringDevice(env: Bytes, kr: Handle, factorKey: Bytes, aad?: Bytes | null): Buffer;
/** Seals under the master key a keyring passphrase slot unlocks. */
export function suiteSealWithKeyringPassphrase(pt: Bytes, kr: Handle, passphrase: Bytes, aad?: Bytes | null): Buffer;
/** Opens a suiteSealWithKeyringPassphrase envelope. */
export function suiteOpenWithKeyringPassphrase(env: Bytes, kr: Handle, passphrase: Bytes, aad?: Bytes | null): Buffer;
/** The 20-byte EVM address of a 65-byte uncompressed secp256k1 public key. */
export function suiteEvmAddress(secp256k1PublicKey: Bytes): Buffer;
/**
 * Seals under a fresh master split into n Shamir shares, any k of which open it; returns the envelope and the n share
 * records.
 */
export function suiteSealThreshold(pt: Bytes, n: number, k: number, aad?: Bytes | null): { envelope: Buffer; shares: Buffer[] };
/** Opens a threshold envelope with any k of its share records. */
export function suiteOpenThreshold(env: Bytes, shares: Bytes[], aad?: Bytes | null): Buffer;
/**
 * Suite v2 ids: xWingSig (0x11, the X-Wing KEM, every profile, the default) and hybridSig (0x12, the library-native
 * X25519 + ML-KEM-768 KEM, full profile only).
 */
export const Suite2Id: { readonly xWingSig: 0x11; readonly hybridSig: 0x12 };
/** Suite v2: the signature binds recipient, KEM ciphertext and AAD. Keys: an X-Wing recipient and a hybridSigKeygen signer. */
export function suite2Seal(pt: Bytes, recipientKemPublic: Bytes, signerSigSecret: Bytes, aad?: Bytes | null, suite?: number): Buffer;
/**
 * Opens a Suite v2 envelope; throws CipherBirdError unless the signature over this recipient, the KEM ciphertext and
 * aad verifies.
 */
export function suite2Open(env: Bytes, recipientKemSecret: Bytes, recipientKemPublic: Bytes, signerSigPublic: Bytes, aad?: Bytes | null): Buffer;
/** The suite id of a Suite v2 envelope, or 0 when it is not one. */
export function suite2SuiteOf(env: Bytes): number;

/**
 * The sealed-messaging tiers: Flagship (X25519 + sntrup761 KEM, Ed25519 + ML-DSA-65 signature) and Fortress (adding
 * ML-KEM-768 and SLH-DSA).
 */
export const SealedTier: { readonly Flagship: 0; readonly Fortress: 1 };
/** Vault and keyring kdf presets. WithoutArgon2 skips the per-message Argon2id
 *  cost and is only for a random master key of at least 32 bytes. */
export const KdfPreset: { readonly Interactive: 0; readonly Sensitive: 1; readonly WithoutArgon2: 2 };
/** Encrypts a sealed stream: preamble() once, push() each chunk, finalize() last; close() when done. */
export class SealedStreamSealer {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** The stream preamble, sent first. */
  preamble(): Buffer;
  /** Encrypts one chunk. */
  push(chunk: Bytes): Buffer;
  /** Encrypts the optional last chunk and returns it with the signed trailer. */
  finalize(last?: Bytes | null): { ciphertext: Buffer; trailer: Buffer };
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/**
 * Decrypts a sealed stream: pull() each chunk, then finalize(trailer) to verify the sender signature over the whole
 * stream.
 */
export class SealedStreamOpener {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Decrypts one chunk; final is true on the last one. */
  pull(ct: Bytes): { plaintext: Buffer; final: boolean };
  /** Verifies the sender signature over the whole stream; throws CipherBirdError when it does not verify. */
  finalize(trailer: Bytes): true;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/** A party's recipient (KEM) and sender (signature) key pairs for Flagship or Fortress sealed messaging. */
export class Identity {
  /** An identity from existing keys; null where this side does not need a key. */
  constructor(tier: number, recipientPublic: Buffer | null, recipientSecret: Buffer | null, senderPublic: Buffer | null, senderSecret: Buffer | null);
  /** Fresh recipient and sender pairs for tier (default Flagship). */
  static generate(tier?: number): Identity;
  /** The SealedTier of the keys. */
  tier: number;
  /** The recipient (KEM) and sender (signature) pairs; publish the public halves and keep the secret ones. */
  recipientPublic: Buffer; recipientSecret: Buffer; senderPublic: Buffer; senderSecret: Buffer;
  /** Signs, then encrypts plaintext to recipientPublic, bound to that recipient. */
  seal(plaintext: Bytes, recipientPublic: Bytes, opts?: SealedOptions | null): Buffer;
  /** Opens an envelope sent to this identity, verifying senderPublic first; throws CipherBirdError on any failure. */
  open(envelope: Bytes, senderPublic: Bytes, opts?: SealedOptions | null): Buffer;
  /** A streaming sealer to recipientPublic, signed by this identity; uses opts.purpose only. */
  newStreamSealer(recipientPublic: Bytes, opts?: SealedOptions | null): SealedStreamSealer;
  /** A streaming opener for a stream whose preamble came from senderPublic; uses opts.purpose only. */
  newStreamOpener(preamble: Bytes, senderPublic: Bytes, opts?: SealedOptions | null): SealedStreamOpener;
}
/** The public metadata of a sealed envelope; throws CipherBirdError (Status.format) when it is not one. */
export function sealedInspect(envelope: Bytes): SealedInfo;
/** Whether the envelope's recipient fingerprint matches recipientPublic. */
export function sealedAddressedTo(envelope: Bytes, recipientPublic: Bytes): boolean;

/** The hybrid-KEM double ratchet (Session v1). */
export class Session {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Responder: a prekey, a hybrid KEM pair; publish its public key. */
  static generatePrekey(): KeyPair;
  /** Initiator: starts a session to the responder's prekey public key. */
  static initiate(responderPrekeyPublic: Bytes): Session;
  /** Responder: accepts a handshake with its prekey pair. */
  static accept(handshake: Bytes, prekeyPublic: Bytes, prekeySecret: Bytes): Session;
  /** The handshake message an initiator sends to the responder (Session.accept); empty on a responder. */
  handshake(): Buffer;
  /** Encrypts the next message, advancing the sending ratchet. */
  encrypt(plaintext: Bytes, aad?: Bytes | null): Buffer;
  /**
   * Decrypts an incoming message, handling ratchet turns and out-of-order delivery; throws CipherBirdError on
   * failure.
   */
  decrypt(message: Bytes, aad?: Bytes | null): Buffer;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/** Session.generatePrekey as a flat function. */
export function generateSessionPrekey(): KeyPair;
/** Session.initiate as a flat function. */
export function initiateSession(responderPrekeyPublic: Bytes): Session;
/** Session.accept as a flat function. */
export function acceptSession(handshake: Bytes, prekeyPublic: Bytes, prekeySecret: Bytes): Session;
/** Session v2: the X-Wing ratchet behind an authenticated handshake; identities are hybridSigKeygen pairs. */
export class Session2 {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Responder: publicKey is the signed prekey bundle to publish, secretKey the 32-byte X-Wing seed to keep. */
  static generatePrekey(responderSigSecret: Bytes): KeyPair;
  /** The X-Wing public key inside a bundle, after its signature verified against the responder identity. */
  static verifyPrekey(bundle: Bytes, responderSigPublic: Bytes): Buffer;
  /**
   * The initiator identity a handshake claims, unverified: use it to look up the expected identity, never to trust
   * it.
   */
  static claimedInitiator(handshake: Bytes): Buffer;
  /** Initiator: verifies the bundle, keys to it and signs the handshake with the initiator identity. */
  static initiate(bundle: Bytes, responderSigPublic: Bytes, initiatorSigPublic: Bytes, initiatorSigSecret: Bytes): Session2;
  /** Responder: accepts a handshake only from expectedInitiatorSigPublic. */
  static accept(handshake: Bytes, bundle: Bytes, prekeySecret: Bytes, responderSigPublic: Bytes, responderSigSecret: Bytes, expectedInitiatorSigPublic: Bytes): Session2;
  /** The handshake message to send to the responder (Session2.accept); empty on a responder. */
  handshake(): Buffer;
  /** Encrypts the next message, advancing the sending ratchet. */
  encrypt(plaintext: Bytes, aad?: Bytes | null): Buffer;
  /** Decrypts an incoming message; throws CipherBirdError on failure. */
  decrypt(message: Bytes, aad?: Bytes | null): Buffer;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/** Session2.generatePrekey as a flat function. */
export function generateSession2Prekey(responderSigSecret: Bytes): KeyPair;
/** Session2.verifyPrekey as a flat function. */
export function verifySession2Prekey(bundle: Bytes, responderSigPublic: Bytes): Buffer;
/** Session2.claimedInitiator as a flat function. */
export function claimedSession2Initiator(handshake: Bytes): Buffer;
/** Session2.initiate as a flat function. */
export function initiateSession2(bundle: Bytes, responderSigPublic: Bytes, initiatorSigPublic: Bytes, initiatorSigSecret: Bytes): Session2;
/** Session2.accept as a flat function. */
export function acceptSession2(handshake: Bytes, bundle: Bytes, prekeySecret: Bytes, responderSigPublic: Bytes, responderSigSecret: Bytes, expectedInitiatorSigPublic: Bytes): Session2;

/** A FROST participant's secret round-1 nonces, hiding and binding, 32 bytes each; never reuse or share them. */
export interface FrostNonces { hiding: Buffer; binding: Buffer; }
/** A participant's public round-1 commitment: its identifier and the 32-byte hiding and binding commitments. */
export interface FrostCommitment { identifier: number; hiding: Buffer; binding: Buffer; }
/** FROST(Ed25519, SHA-512) t-of-n threshold signatures (RFC 9591); the aggregate is an ordinary Ed25519 signature. */
export const Frost: {
  /**
   * Trusted-dealer split of a fresh group key into n 32-byte shares, any t of which sign; share i has identifier i +
   * 1.
   */
  keygen(n: number, t: number): { groupPublicKey: Buffer; secretShares: Buffer[]; publicShares: Buffer[] };
  /** Round 1: fresh random nonces and the public commitment for a share; keep the nonces secret. */
  commit(shareSecret: Bytes, identifier: number): { nonces: FrostNonces; commitment: FrostCommitment };
  /** Deterministic round 1 from caller nonces, for test vectors. */
  commitWithNonces(identifier: number, hiding: Bytes, binding: Bytes): { nonces: FrostNonces; commitment: FrostCommitment };
  /** Round 2: this participant's 32-byte signature share over msg, given every signer's commitment. */
  sign(identifier: number, shareSecret: Bytes, groupPublicKey: Bytes, nonces: FrostNonces, msg: Bytes, commitments: FrostCommitment[]): Buffer;
  /** Joins the signature shares into one 64-byte Ed25519 signature. */
  aggregate(groupPublicKey: Bytes, msg: Bytes, commitments: FrostCommitment[], sigShares: Bytes[]): Buffer;
  /** Checks an aggregate signature with standard Ed25519; false when it does not verify. */
  verify(msg: Bytes, sig: Bytes, groupPublicKey: Bytes): boolean;
  /** Checks one participant's signature share against its public share; false when it does not verify. */
  verifyShare(identifier: number, publicShare: Bytes, sigShare: Bytes, commitment: FrostCommitment, groupPublicKey: Bytes, msg: Bytes, commitments: FrostCommitment[]): boolean;
};

/** An established one-directional HPKE context (Hpke.setupS or Hpke.setupR); close() when done. */
export class HpkeContext {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Sender: encrypts the next message, advancing the sequence. */
  seal(plaintext: Bytes, aad?: Bytes | null): Buffer;
  /** Receiver: decrypts the next message, advancing the sequence; throws CipherBirdError on failure. */
  open(ciphertext: Bytes, aad?: Bytes | null): Buffer;
  /** A length-byte secret bound to this context (RFC 9180 section 5.3). */
  export(exporterContext: Bytes | null, length: number): Buffer;
  /** Releases the context and wipes its keys; safe to call twice. */
  close(): void;
}
/**
 * HPKE KEM ids (IANA): DhkemX25519 (public key 32, enc 32, every mode), MlKem768 (public key 1184, enc 1088, base and
 * psk) and XWing (public key 1216, enc 1120, base and psk).
 */
export const HpkeKem: { readonly DhkemX25519: 0x0020; readonly MlKem768: 0x0041; readonly XWing: 0x647A };
/** Sender inputs by mode: psk and pskId for the psk modes, skS (the sender secret key) for the auth modes. */
export interface HpkeSenderOptions { psk?: Bytes | null; pskId?: Bytes | null; skS?: Bytes | null; }
/** Receiver inputs by mode: psk and pskId for the psk modes, pkS (the sender public key) for the auth modes. */
export interface HpkeReceiverOptions { psk?: Bytes | null; pskId?: Bytes | null; pkS?: Bytes | null; }
/**
 * HPKE (RFC 9180) over DHKEM(X25519, HKDF-SHA256) unless a *Kem call names another KEM; interoperates with any
 * conformant HPKE.
 */
export const Hpke: {
  /** KDF ids: HKDF-SHA256 (1) and HKDF-SHA512 (3). */
  Kdf: { readonly Sha256: 1; readonly Sha512: 3 };
  /** AEAD ids; AES-GCM needs the OpenSSL-enabled build, and ExportOnly allows only export(). */
  Aead: { readonly Aes128Gcm: 1; readonly Aes256Gcm: 2; readonly ChaCha20Poly1305: 3; readonly ExportOnly: 0xFFFF };
  /** Modes: Base, Psk, Auth and AuthPsk. */
  Mode: { readonly Base: 0; readonly Psk: 1; readonly Auth: 2; readonly AuthPsk: 3 };
  /** The KEM ids of HpkeKem. */
  Kem: typeof HpkeKem;
  /** A fresh X25519 pair, 32 bytes each. */
  keygen(): KeyPair;
  /** The DHKEM(X25519) pair of input keying material (deterministic). */
  deriveKeyPair(ikm: Bytes): KeyPair;
  /** Sender key schedule: returns enc to send and the sending context. */
  setupS(kdf: number, aead: number, mode: number, recipientPublic: Bytes, info: Bytes, opts?: HpkeSenderOptions): { enc: Buffer; context: HpkeContext };
  /** Receiver key schedule from enc and the recipient secret key. */
  setupR(kdf: number, aead: number, mode: number, enc: Bytes, recipientSecret: Bytes, info: Bytes, opts?: HpkeReceiverOptions): HpkeContext;
  /** One-shot base-mode encryption; returns enc and ct. */
  sealBase(kdf: number, aead: number, recipientPublic: Bytes, info: Bytes, plaintext: Bytes, aad?: Bytes | null): { enc: Buffer; ct: Buffer };
  /** One-shot base-mode decryption; throws CipherBirdError on failure. */
  openBase(kdf: number, aead: number, enc: Bytes, recipientSecret: Bytes, info: Bytes, ciphertext: Bytes, aad?: Bytes | null): Buffer;
  /** Whether this build offers kem. */
  kemAvailable(kem: number): boolean;
  /** A fresh pair for kem. */
  keygenKem(kem: number): KeyPair;
  /** The deterministic pair of ikm for kem. */
  deriveKeyPairKem(kem: number, ikm: Bytes): KeyPair;
  /** setupS with a chosen KEM; the post-quantum KEMs support the base and psk modes. */
  setupSKem(kem: number, kdf: number, aead: number, mode: number, recipientPublic: Bytes, info: Bytes, opts?: HpkeSenderOptions): { enc: Buffer; context: HpkeContext };
  /** setupR with a chosen KEM. */
  setupRKem(kem: number, kdf: number, aead: number, mode: number, enc: Bytes, recipientSecret: Bytes, info: Bytes, opts?: HpkeReceiverOptions): HpkeContext;
};
/** Hpke.kemAvailable as a flat function. */
export function hpkeKemAvailable(kem: number): boolean;
/** Hpke.keygenKem as a flat function. */
export function hpkeKeygenKem(kem: number): KeyPair;
/** Hpke.deriveKeyPairKem as a flat function. */
export function hpkeDeriveKeypairKem(kem: number, ikm: Bytes): KeyPair;
/** Hpke.setupSKem as a flat function. */
export function hpkeSetupSKem(kem: number, kdf: number, aead: number, mode: number, recipientPublic: Bytes, info: Bytes, opts?: HpkeSenderOptions): { enc: Buffer; context: HpkeContext };
/** Hpke.setupRKem as a flat function. */
export function hpkeSetupRKem(kem: number, kdf: number, aead: number, mode: number, enc: Bytes, recipientSecret: Bytes, info: Bytes, opts?: HpkeReceiverOptions): HpkeContext;

/** ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381): a public-key PRF with a 64-byte output and an 80-byte proof. */
export const Ecvrf: {
  /** A fresh pair: 32-byte public key, 32-byte secret seed. */
  keygen(): KeyPair;
  /** The 32-byte public key of a 32-byte secret seed. */
  publicKey(secretKey: Bytes): Buffer;
  /** The 80-byte proof for alpha. */
  prove(secretKey: Bytes, alpha: Bytes): Buffer;
  /** The 64-byte output (beta) a proof commits to. */
  proofToHash(proof: Bytes): Buffer;
  /**
   * The 64-byte beta when the proof is valid for alpha under publicKey; throws CipherBirdError (Status.verify) when
   * it is not.
   */
  verify(publicKey: Bytes, alpha: Bytes, proof: Bytes): Buffer;
};

/**
 * BBS signatures (BLS12-381-SHA-256) with selective disclosure, per-verifier pseudonyms and blind issuance. Secret
 * key 32 bytes, public key 96, signature 80; scalars are 32-byte big-endian.
 */
export const Bbs: {
  /** A pair from at least 32 bytes of key material and optional key info; throws Error on shorter material. */
  keygen(keyMaterial: Bytes, keyInfo?: Bytes | null): KeyPair;
  /** The 96-byte public key of a 32-byte secret key. */
  skToPk(secretKey: Bytes): Buffer;
  /** An 80-byte signature over a vector of messages. */
  sign(secretKey: Bytes, publicKey: Bytes, header: Bytes, messages: Bytes[]): Buffer;
  /** Checks a signature over the messages; false when it does not verify. */
  verify(publicKey: Bytes, signature: Bytes, header: Bytes, messages: Bytes[]): boolean;
  /**
   * A selective-disclosure proof revealing the messages at disclosedIndexes (0-based into the full vector); ph is the
   * presentation header.
   */
  proofGen(publicKey: Bytes, signature: Bytes, header: Bytes, ph: Bytes, messages: Bytes[], disclosedIndexes: number[]): Buffer;
  /** Checks a proof given the disclosed messages, aligned with disclosedIndexes; false when it does not verify. */
  proofVerify(publicKey: Bytes, proof: Bytes, header: Bytes, ph: Bytes, disclosedMessages: Bytes[], disclosedIndexes: number[]): boolean;
  /**
   * Holder: commits to committedMessages and proverNyms (scalars the issuer must not learn); keep secretProverBlind.
   */
  commitWithNym(committedMessages: Bytes[], proverNyms: Bytes[]): { commitmentWithProof: Buffer; secretProverBlind: Buffer };
  /**
   * Issuer: blind-signs the commitment and its own messages, adding signerNymEntropy to the last nym; returns an
   * 80-byte signature.
   */
  blindSignWithNym(secretKey: Bytes, publicKey: Bytes, commitmentWithProof: Bytes, header: Bytes, messages: Bytes[], signerNymEntropy: Bytes, lengthNymVector: number): Buffer;
  /** The nym secrets: proverNyms with signerNymEntropy added to the last, as concatenated 32-byte scalars. */
  finalizeNymSecrets(proverNyms: Bytes[], signerNymEntropy: Bytes): Buffer;
  /** The deterministic 48-byte pseudonym for contextId. */
  calculatePseudonym(contextId: Bytes, nymSecrets: Bytes[]): Buffer;
  /** Holder: a pseudonym-bound selective-disclosure proof; returns the proof and the 48-byte pseudonym. */
  proofGenWithPseudonym(publicKey: Bytes, signature: Bytes, header: Bytes, ph: Bytes, contextId: Bytes, signerMessages: Bytes[], committedMessages: Bytes[], secretProverBlind: Bytes, nymSecrets: Bytes[], disclosedSignerIndexes: number[], disclosedCommittedIndexes: number[]): { proof: Buffer; pseudonym: Buffer };
  /**
   * Checks a pseudonym-bound proof. The disclosed messages and indexes combine signer and committed ones, committed
   * index j passed as j + L + 1; false when it does not verify.
   */
  proofVerifyWithPseudonym(publicKey: Bytes, proof: Bytes, header: Bytes, ph: Bytes, contextId: Bytes, pseudonym: Bytes, L: number, lengthNymVector: number, disclosedMessages: Bytes[], disclosedIndexes: number[]): boolean;
  /** Holder: commits to committedMessages for blind issuance without pseudonyms; keep secretProverBlind. */
  blindCommit(committedMessages: Bytes[]): { commitmentWithProof: Buffer; secretProverBlind: Buffer };
  /** Issuer: blind-signs the commitment and its own messages; returns an 80-byte signature. */
  blindSign(secretKey: Bytes, publicKey: Bytes, commitmentWithProof: Bytes, header: Bytes, messages: Bytes[]): Buffer;
  /** Holder: checks a blind signature with the kept secretProverBlind; false when it does not verify. */
  verifyBlindSign(publicKey: Bytes, signature: Bytes, header: Bytes, messages: Bytes[], committedMessages: Bytes[], secretProverBlind: Bytes): boolean;
  /** Maps msg under dst to a canonical 32-byte big-endian scalar below r, for a stable nym seed. */
  hashToScalar(msg: Bytes, dst: Bytes): Buffer;
  /** A fresh random canonical 32-byte big-endian scalar below r. */
  randomScalar(): Buffer;
};

/** OPRF (RFC 9497, ristretto255-SHA-512, base mode). Elements and scalars are 32 bytes; the output is 64. */
export const Oprf: {
  /** A server pair from seed and optional info (deterministic). */
  deriveKeyPair(seed: Bytes, info?: Bytes | null): KeyPair;
  /** Client: blinds input with a fresh scalar; send blindedElement and keep blind. */
  blind(input: Bytes): { blind: Buffer; blindedElement: Buffer };
  /** blind with a caller 32-byte scalar, for test vectors. */
  blindWithScalar(input: Bytes, blindScalar: Bytes): { blind: Buffer; blindedElement: Buffer };
  /** Server: evaluates a blinded element under the secret key without seeing the input. */
  blindEvaluate(secretKey: Bytes, blindedElement: Bytes): Buffer;
  /** Client: unblinds the evaluated element into the 64-byte PRF output. */
  finalize(input: Bytes, blindScalar: Bytes, evaluatedElement: Bytes): Buffer;
  /** Server one-shot: the 64-byte PRF output of input under the secret key. */
  evaluate(secretKey: Bytes, input: Bytes): Buffer;
};

/**
 * OPAQUE-3DH (ristretto255-SHA-512): a password-authenticated key exchange in which the password never leaves the
 * client. A null identity defaults to the public key.
 */
export const Opaque: {
  /** Client registration step 1: blinds the password; send request and keep blind. */
  registrationRequest(password: Bytes): { blind: Buffer; request: Buffer };
  /** Server registration step: the 64-byte registration response. */
  registrationResponse(request: Bytes, serverPublicKey: Bytes, credentialIdentifier: Bytes, oprfSeed: Bytes): Buffer;
  /** Client registration step 2: the record to upload and the export key. */
  finalizeRequest(password: Bytes, blind: Bytes, response: Bytes, serverIdentity?: Bytes | null, clientIdentity?: Bytes | null): { record: Buffer; exportKey: Buffer };
  /** Client login step 1: KE1 to send and the client state to keep. */
  clientInit(password: Bytes): { ke1: Buffer; clientState: Buffer };
  /** Server login step 1: KE2 to send and the server state to keep. */
  serverRespond(context: Bytes, serverPrivateKey: Bytes, serverPublicKey: Bytes, record: Bytes, credentialIdentifier: Bytes, oprfSeed: Bytes, ke1: Bytes, serverIdentity?: Bytes | null, clientIdentity?: Bytes | null): { ke2: Buffer; serverState: Buffer };
  /**
   * Client login step 2: authenticates the server and returns KE3, the session key and the export key; throws
   * CipherBirdError on a wrong password.
   */
  clientFinish(clientState: Bytes, ke2: Bytes, context: Bytes, serverIdentity?: Bytes | null, clientIdentity?: Bytes | null): { ke3: Buffer; sessionKey: Buffer; exportKey: Buffer };
  /** Server login step 2: verifies KE3 and returns the session key; throws CipherBirdError on failure. */
  serverFinish(serverState: Bytes, ke3: Bytes): Buffer;
};

/** Incremental BLAKE3; finalize(0) gives 32 bytes, larger lengths use the extendable output. */
export class Blake3Hasher {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Feeds bytes; throws CipherBirdError (Status.state) after finalize(). */
  update(data: Bytes): void;
  /** The digest; outLen 0 (default) gives 32 bytes. No updates are accepted afterwards. */
  finalize(outLen?: number): Buffer;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/** A new incremental BLAKE3 hasher; a 32-byte key selects keyed (MAC) mode, and any other key length throws Error. */
export function blake3Hasher(key?: Bytes | null): Blake3Hasher;
/** Noise_XX_25519_ChaChaPoly_SHA256. */
export class Noise {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** The next handshake message on this side's turn, carrying an optional payload. */
  writeMessage(payload?: Bytes | null): Buffer;
  /** Consumes the peer's handshake message and returns its payload. */
  readMessage(message: Bytes): Buffer;
  /** True once all three handshake messages are processed. */
  handshakeFinished(): boolean;
  /** The 32-byte channel-binding hash both sides agree on after the handshake. */
  handshakeHash(): Buffer;
  /** The peer's 32-byte static X25519 public key; pin it to stop a man in the middle. */
  remoteStatic(): Buffer;
  /**
   * Derives the transport states; throws CipherBirdError (Status.state) when the handshake is unfinished or already
   * split.
   */
  split(): void;
  /** Seals one transport record after split(): ciphertext | tag. */
  encrypt(plaintext: Bytes, ad?: Bytes | null): Buffer;
  /** Opens the next record in order after split(). */
  decrypt(ciphertext: Bytes, ad?: Bytes | null): Buffer;
  /**
   * Opens the record sent at nonceCounter without advancing the session counter. The caller must use each counter
   * once and keep order, and must not mix it with encrypt or decrypt concurrently.
   */
  decryptAt(nonceCounter: number | bigint, ciphertext: Bytes, ad?: Bytes | null): Buffer;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/**
 * A Noise XX state for this side from its 32-byte X25519 pair; both sides must use the same prologue. Throws Error
 * for other key lengths.
 */
export function noise(initiator: boolean, staticPublic: Bytes, staticSecret: Bytes, prologue?: Bytes | null): Noise;

/** The FIPS profile: everything runs inside the OpenSSL FIPS Provider when the engine was built for it; otherwise available() is false and every call throws. */
export const FipsHash: { readonly Sha256: 0; readonly Sha384: 1; readonly Sha512: 2; readonly Sha3_256: 3 };
/** The FIPS provider state (Fips.status). */
export interface FipsStatus {
  /** Whether the provider is loaded, its self tests passed and approved mode is on. */
  loaded: boolean; selfTestsPassed: boolean; approvedMode: boolean;
  /** The provider name and version, the module directory and the OpenSSL config file in use. */
  providerName: string; providerVersion: string; moduleDirectory: string; configFile: string;
}
/**
 * A FIPS key envelope (FKR1): a 32-byte master secret wrapped by up to 16 passphrase (PBKDF2-SHA256) or key-factor
 * (HKDF-SHA256) slots under AES-256-GCM. Adding a slot needs an unlocked envelope; close() when done.
 */
export class FipsEnvelope {
  /** Instances come from the functions that create them, never from `new`. */
  private constructor();
  /** Adds a PBKDF2 passphrase slot; iterations at least 1000 (default 600000). */
  addPassphraseSlot(passphrase: Bytes, iterations?: number): void;
  /** Adds a key-factor slot; the factor is at least 32 bytes. */
  addKeySlot(factor: Bytes): void;
  /** Unlocks with a passphrase and returns the 32-byte master secret. */
  unlockWithPassphrase(passphrase: Bytes): Buffer;
  /** Unlocks with a key factor and returns the 32-byte master secret. */
  unlockWithKey(factor: Bytes): Buffer;
  /** Removes the slot at index. */
  removeSlot(index: number): void;
  /** The number of slots. */
  readonly slotCount: number;
  /** The FKR1 blob to store. */
  serialise(): Buffer;
  /** Releases the native handle; safe to call twice. */
  close(): void;
}
/**
 * The FIPS profile API. Outside a fips-profile engine every call except available() and status() throws
 * CipherBirdError (Status.unavailable); inside it, call init() first.
 */
export const Fips: {
  /** The hash selectors, FipsHash. */
  Hash: typeof FipsHash;
  /** Whether the loaded engine is the fips profile. */
  available(): boolean;
  /**
   * Loads the validated module from moduleDir with the OpenSSL config at configFile, runs its self tests and enters
   * approved mode; null falls back to CIPHERBIRD_FIPS_MODULE_DIR and CIPHERBIRD_FIPS_CONFIG.
   */
  init(opts?: { moduleDir?: string | null; configFile?: string | null }): void;
  /** The provider state in this process; all false and empty outside the fips profile. */
  status(): FipsStatus;
  /** The digest of data under a FipsHash. */
  digest(hash: number, data: Bytes): Buffer;
  /** HMAC of data under key (at least 14 bytes). */
  hmac(hash: number, key: Bytes, data: Bytes): Buffer;
  /** Constant-time HMAC check; false on a mismatch or malformed input. */
  hmacVerify(hash: number, key: Bytes, data: Bytes, tag: Bytes): boolean;
  /** HKDF (SP 800-56C r2) to outLen bytes (default 32). */
  hkdf(hash: number, ikm: Bytes, outLen?: number, opts?: { salt?: Bytes | null; info?: Bytes | null }): Buffer;
  /**
   * PBKDF2 (SP 800-132): salt at least 16 bytes, iterations at least 1000 (default 600000), outLen at least 14
   * (default 32).
   */
  pbkdf2(hash: number, password: Bytes, salt: Bytes, opts?: { iterations?: number; outLen?: number }): Buffer;
  /** n bytes from the module's CTR_DRBG. */
  random(n: number): Buffer;
  /** AES-256-GCM with the IV built inside the module: iv(12) | ciphertext | tag(16). */
  aesGcmEncrypt(key: Bytes, plaintext: Bytes, aad?: Bytes | null): Buffer;
  /** Opens an aesGcmEncrypt blob; every failure throws as an authentication failure. */
  aesGcmDecrypt(key: Bytes, wire: Bytes, aad?: Bytes | null): Buffer;
  /** A P-256 pair: 65-byte uncompressed public key, 32-byte private key. */
  p256Keygen(): KeyPair;
  /** The 32-byte ECDH shared secret. */
  p256Ecdh(privateKey: Bytes, peerPublic: Bytes): Buffer;
  /** ECDSA with SHA-256; a DER signature. */
  p256Sign(privateKey: Bytes, message: Bytes): Buffer;
  /** Checks a DER ECDSA signature; false when it does not verify. */
  p256Verify(publicKey: Bytes, message: Bytes, signature: Bytes): boolean;
  /** The public point of a private scalar, computed by libcrypto outside the module boundary. */
  p256PublicKey(privateKey: Bytes): Buffer;
  /**
   * One-shot HPKE base mode, DHKEM(P-256) + HKDF-SHA256 + AES-256-GCM; returns the 65-byte enc and the ciphertext.
   */
  hpkeP256Seal(recipientPublic: Bytes, plaintext: Bytes, opts?: { info?: Bytes | null; aad?: Bytes | null }): { enc: Buffer; ciphertext: Buffer };
  /** Opens an hpkeP256Seal ciphertext with enc and the recipient pair. */
  hpkeP256Open(enc: Bytes, recipientSecret: Bytes, recipientPublic: Bytes, ciphertext: Bytes, opts?: { info?: Bytes | null; aad?: Bytes | null }): Buffer;
  /** A fresh envelope with a module-generated master secret and no slots. */
  envelopeCreate(): FipsEnvelope;
  /** A stored envelope, locked; unlock it before adding slots. */
  envelopeDeserialise(blob: Bytes): FipsEnvelope;
};
/** Fips.available as a flat function. */
export const fipsAvailable: typeof Fips.available;
/** Fips.init as a flat function. */
export const fipsInit: typeof Fips.init;
/** Fips.status as a flat function. */
export const fipsStatus: typeof Fips.status;
/** Fips.digest as a flat function. */
export const fipsDigest: typeof Fips.digest;
/** Fips.hmac as a flat function. */
export const fipsHmac: typeof Fips.hmac;
/** Fips.hmacVerify as a flat function. */
export const fipsHmacVerify: typeof Fips.hmacVerify;
/** Fips.hkdf as a flat function. */
export const fipsHkdf: typeof Fips.hkdf;
/** Fips.pbkdf2 as a flat function. */
export const fipsPbkdf2: typeof Fips.pbkdf2;
/** Fips.random as a flat function. */
export const fipsRandom: typeof Fips.random;
/** Fips.aesGcmEncrypt as a flat function. */
export const fipsAesGcmEncrypt: typeof Fips.aesGcmEncrypt;
/** Fips.aesGcmDecrypt as a flat function. */
export const fipsAesGcmDecrypt: typeof Fips.aesGcmDecrypt;
/** Fips.p256Keygen as a flat function. */
export const fipsP256Keygen: typeof Fips.p256Keygen;
/** Fips.p256Ecdh as a flat function. */
export const fipsP256Ecdh: typeof Fips.p256Ecdh;
/** Fips.p256Sign as a flat function. */
export const fipsP256Sign: typeof Fips.p256Sign;
/** Fips.p256Verify as a flat function. */
export const fipsP256Verify: typeof Fips.p256Verify;
/** Fips.p256PublicKey as a flat function. */
export const fipsP256PublicKey: typeof Fips.p256PublicKey;
/** Fips.hpkeP256Seal as a flat function. */
export const fipsHpkeP256Seal: typeof Fips.hpkeP256Seal;
/** Fips.hpkeP256Open as a flat function. */
export const fipsHpkeP256Open: typeof Fips.hpkeP256Open;
/** Fips.envelopeCreate as a flat function. */
export const fipsEnvelopeCreate: typeof Fips.envelopeCreate;
/** Fips.envelopeDeserialise as a flat function. */
export const fipsEnvelopeDeserialise: typeof Fips.envelopeDeserialise;

/* Security profiles and composable recipes. */
/** A SecurityProfile name, from ordinary to maximal. */
export type SecurityProfileName = 'balanced' | 'high' | 'maximum';
/** Coherent algorithm parameter sets: balanced, high and maximum. */
export const SecurityProfile: {
  /** The three profile names. */
  readonly balanced: 'balanced'; readonly high: 'high'; readonly maximum: 'maximum';
  /**
   * Every parameter of a profile, moving together: the ML-KEM, ML-DSA and SLH-DSA levels, the sealed tier, the KDF
   * preset, the Argon2id cost (memory in bytes) and the default cascade.
   */
  params(profile: SecurityProfileName): {
    mlKemLevel: number; mlDsaLevel: number; slhDsaLevel: number; slhDsaHash: number; sealedTier: number; kdfPreset: number;
    argon2Ops: number; argon2Memory: number; cascade: ProtectionLayer[];
  };
};
/**
 * One authenticated-encryption layer of a Recipe cascade. Subclass it with an id in 128..255 and register() it on
 * both sides; seal must bind aad and open must throw on any change.
 */
export abstract class ProtectionLayer {
  /** Recorded in the envelope header: built-ins use 1 to 4, custom layers 128 to 255. */
  abstract readonly id: number;
  /** Feeds this layer's HKDF info string; part of the wire format. */
  abstract readonly wireName: string;
  /** Encrypts plaintext under a fresh 32-byte layer key, binding aad. */
  abstract seal(api: typeof import('.'), key: Buffer, aad: Buffer, plaintext: Buffer): Buffer;
  /** Decrypts; must throw on a wrong key, a different aad or any change. */
  abstract open(api: typeof import('.'), key: Buffer, aad: Buffer, ciphertext: Buffer): Buffer;
  /** Makes a custom layer resolvable by id when opening; registering an id again under another wireName throws. */
  static register(layer: ProtectionLayer): void;
  /** XChaCha20-Poly1305 (id 1): a large nonce and no timing-sensitive tables. */
  static readonly xchacha20Poly1305: ProtectionLayer;
  /** AES-256-GCM (id 2): a cipher family other than ChaCha. */
  static readonly aes256Gcm: ProtectionLayer;
  /** The key-committing AEAD (id 3): binds the ciphertext to exactly one key. */
  static readonly committing: ProtectionLayer;
  /** A full MolecularVault as one layer (id 4). */
  static readonly molecular: ProtectionLayer;
}
/** The XChaCha20-Poly1305 layer: id 1, wireName 'xchacha20Poly1305'. */
export class XChaCha20Layer extends ProtectionLayer { readonly id: 1; readonly wireName: string; seal(api: unknown, key: Buffer, aad: Buffer, plaintext: Buffer): Buffer; open(api: unknown, key: Buffer, aad: Buffer, ciphertext: Buffer): Buffer; }
/** The AES-256-GCM layer: id 2, wireName 'aes256Gcm'. */
export class Aes256GcmLayer extends ProtectionLayer { readonly id: 2; readonly wireName: string; seal(api: unknown, key: Buffer, aad: Buffer, plaintext: Buffer): Buffer; open(api: unknown, key: Buffer, aad: Buffer, ciphertext: Buffer): Buffer; }
/** The key-committing AEAD layer: id 3, wireName 'committing'. */
export class CommittingLayer extends ProtectionLayer { readonly id: 3; readonly wireName: string; seal(api: unknown, key: Buffer, aad: Buffer, plaintext: Buffer): Buffer; open(api: unknown, key: Buffer, aad: Buffer, ciphertext: Buffer): Buffer; }
/** The MolecularVault layer: id 4, wireName 'molecular'. */
export class MolecularLayer extends ProtectionLayer { readonly id: 4; readonly wireName: string; seal(api: unknown, key: Buffer, aad: Buffer, plaintext: Buffer): Buffer; open(api: unknown, key: Buffer, aad: Buffer, ciphertext: Buffer): Buffer; }
/** A layer that is itself a mixture of layers. */
export class CascadeLayer extends ProtectionLayer {
  /** A cascade with its own id and wireName over layers, innermost first; throws Error when layers is empty. */
  constructor(o: { id: number; wireName: string; layers: ProtectionLayer[] });
  /** The cascade's id, 128 to 255 for a custom one. */
  readonly id: number;
  /** The cascade's wireName, which also feeds each inner sub-key. */
  readonly wireName: string;
  /** The inner layers, innermost first. */
  readonly layers: ProtectionLayer[];
  /** Applies every inner layer in order, each under its own HKDF sub-key of key. */
  seal(api: unknown, key: Buffer, aad: Buffer, plaintext: Buffer): Buffer;
  /** Removes the inner layers in reverse order. */
  open(api: unknown, key: Buffer, aad: Buffer, ciphertext: Buffer): Buffer;
}
/**
 * Where a Recipe's 32-byte root key comes from. Subclass it with an id in 128..255; the recipe refuses a root key of
 * any other length.
 */
export abstract class KeySource {
  /** Recorded in the envelope header: built-ins use 0 to 3, custom sources 128 to 255. */
  abstract readonly id: number;
  /** A name for logs and Recipe.describe(). */
  abstract readonly label: string;
  /** The 32-byte root key; salt is fresh per envelope, argon2Ops and argon2Memory are the recipe's Argon2id cost. */
  abstract deriveRoot(api: typeof import('.'), salt: Buffer, argon2Ops: number, argon2Memory: number): Buffer;
}
/** A 32-byte full-entropy key used as is (id 0); throws Error for any other length. */
export class RawKeySource extends KeySource { constructor(key: Bytes); readonly id: 0; readonly label: 'raw'; deriveRoot(): Buffer; }
/** A passphrase stretched with Argon2id at the recipe's cost (id 1). */
export class PassphraseKeySource extends KeySource { constructor(passphrase: Bytes); readonly id: 1; readonly label: 'passphrase'; deriveRoot(api: unknown, salt: Buffer, ops: number, mem: number): Buffer; }
/** The key derived deterministically from a media file (id 2). */
export class KeyFileSource extends KeySource { constructor(path: string); readonly id: 2; readonly label: 'keyFile'; deriveRoot(api: unknown): Buffer; }
/** A media buffer as the key; the same bytes always yield the same key. */
export class KeyBytesSource extends KeySource { constructor(bytes: Bytes); readonly id: 3; readonly label: 'keyBytes'; deriveRoot(api: unknown): Buffer; }
/**
 * How a Recipe signs and verifies the plaintext. Subclass it with an id in 128..255; the signature is applied before
 * encryption, so it stays confidential.
 */
export abstract class SignatureScheme {
  /** Recorded in the envelope header: built-ins use 1 and 2, custom schemes 128 to 255. */
  abstract readonly id: number;
  /** A name for logs and errors. */
  abstract readonly label: string;
  /** The signature over message; a verify-only scheme throws. */
  abstract sign(api: typeof import('.'), message: Buffer): Buffer;
  /** Whether signature is valid over message. */
  abstract verify(api: typeof import('.'), message: Buffer, signature: Buffer): boolean;
}
/** Ed25519 for a Recipe: pass secretKey to sign, publicKey to verify, or both. */
export class Ed25519Signature extends SignatureScheme {
  /** Copies whichever keys are given. */
  constructor(keys?: { secretKey?: Bytes | null; publicKey?: Bytes | null });
  /** Scheme id 1, label 'ed25519'. */
  readonly id: 1; readonly label: 'ed25519';
  /** sign throws Error without a secret key; verify is false without a public key. */
  sign(api: unknown, message: Buffer): Buffer; verify(api: unknown, message: Buffer, signature: Buffer): boolean;
}
/** Ed25519 + ML-DSA-65 for a Recipe (hybridSigKeygen keys): a forgery needs breaking both. */
export class HybridSignature extends SignatureScheme {
  /** Copies whichever keys are given. */
  constructor(keys?: { secretKey?: Bytes | null; publicKey?: Bytes | null });
  /** Scheme id 2, label 'hybrid'. */
  readonly id: 2; readonly label: 'hybrid';
  /** sign throws Error without a secret key; verify is false without a public key. */
  sign(api: unknown, message: Buffer): Buffer; verify(api: unknown, message: Buffer, signature: Buffer): boolean;
}
/** The built-in signature selectors of Recipe.signedBy and the envelope header. */
export const SignatureAlgorithm: { readonly none: 0; readonly ed25519: 1; readonly hybrid: 2 };
/** A composable protection pipeline whose envelope opens in every CipherBird binding. */
export class Recipe {
  /** A recipe at profile (default balanced) over the API object; recipe() is the usual way in. */
  constructor(api: unknown, profile?: SecurityProfileName);
  /** The SecurityProfile the recipe started from. */
  profile: SecurityProfileName;
  /** Uses any KeySource, built in or custom. */
  withKeySource(source: KeySource): this;
  /** Derives the root key from a passphrase with Argon2id. */
  withPassphrase(passphrase: Bytes): this;
  /** Uses a 32-byte full-entropy key directly. */
  withKey(key: Bytes): this;
  /** Derives the root key deterministically from a media file. */
  withKeyFile(path: string): this;
  /** Replaces the cascade with these layers, innermost first; throws Error when empty. */
  withLayers(layers: ProtectionLayer[]): this;
  /** Appends one layer on the outside of the cascade. */
  addLayer(layer: ProtectionLayer): this;
  /** Overrides the Argon2id cost; only meaningful with a passphrase. */
  argon2Cost(o?: { ops?: number; memoryBytes?: number }): this;
  /** Signs with any SignatureScheme. */
  signedWith(scheme: SignatureScheme): this;
  /** Verifies with any SignatureScheme; required for a custom scheme. */
  verifiedWith(scheme: SignatureScheme): this;
  /** Signs the plaintext before encryption with a built-in scheme (default ed25519). */
  signedBy(secretKey: Bytes, algorithm?: number): this;
  /** The public key open() verifies against, for either built-in scheme. */
  verifiedBy(publicKey: Bytes): this;
  /** Applies a FecScheme to the finished envelope. */
  withFec(scheme: number): this;
  /** A human-readable summary for logs and review. */
  describe(): string;
  /** Protects plaintext and returns the envelope. */
  seal(plaintext: Bytes): Buffer;
  /** Recovers the plaintext; throws on a wrong key, an altered byte, a missing verifier or a bad signature. */
  open(envelope: Bytes): Buffer;
  /** Seals, then hides the envelope in a cover file, writing the carrier to outputPath. */
  sealIntoCarrier(plaintext: Bytes, o: { coverPath: string; outputPath: string }): void;
  /** Extracts and opens an envelope written by sealIntoCarrier. */
  openFromCarrier(stegoPath: string): Buffer;
}
/** A Recipe at the given profile's settings (default balanced). */
export function recipe(profile?: SecurityProfileName): Recipe;
/** A Recipe using the strongest option at every choice. */
export function maximumSecurity(): Recipe;

/* Easy mode. */
/** A signature algorithm by name or SignatureAlgorithm value. */
export type SignatureAlgorithmRef = 'ed25519' | 'hybrid' | 1 | 2;
/** A 32-byte symmetric key with the safe choices built in: committing AEAD, Argon2id passphrases, HKDF sub-keys. */
export class SymmetricKey {
  /** A fresh random key. */
  static generate(): SymmetricKey;
  /** Wraps 32 bytes of key material (copied); RangeError for any other length. */
  static fromBytes(key: Bytes): SymmetricKey;
  /** A key from 64 hex digits, optionally 0x-prefixed. */
  static fromHex(hex: string): SymmetricKey;
  /** A key from base64. */
  static fromBase64(b64: string): SymmetricKey;
  /**
   * Stretches a passphrase with Argon2id. salt must be at least 16 random bytes stored with the ciphertext; the cost
   * comes from profile unless ops and memoryBytes override it.
   */
  static fromPassphrase(passphrase: Bytes, opts: { salt: Bytes; profile?: SecurityProfileName; ops?: number; memoryBytes?: number }): SymmetricKey;
  /** fromPassphrase for a passphrase given as bytes. */
  static fromPassphraseBytes(passphrase: Bytes, opts: { salt: Bytes; profile?: SecurityProfileName; ops?: number; memoryBytes?: number }): SymmetricKey;
  /** A copy of the raw key bytes; wipe it when done. */
  readonly bytes: Buffer;
  /** The key as hex. */
  readonly hex: string;
  /** The key as base64. */
  readonly base64: string;
  /** The key as a Recipe key source. */
  readonly asKeySource: KeySource;
  /** Whether destroy() has run. */
  readonly isDestroyed: boolean;
  /** An independent sub-key for purpose (HKDF); different purposes never collide. */
  derive(purpose: string): SymmetricKey;
  /** Encrypts with the key-committing AEAD; aad is authenticated, not encrypted. */
  encrypt(plaintext: Bytes, opts?: { aad?: Bytes | null }): Buffer;
  /** Decrypts; throws CipherBirdError when the key, the data or aad do not match. */
  decrypt(ciphertext: Bytes, opts?: { aad?: Bytes | null }): Buffer;
  /** Encrypts a string and returns base64. */
  encryptText(text: string, opts?: { aad?: string | null }): string;
  /** Decrypts encryptText output back to the string. */
  decryptText(b64: string, opts?: { aad?: string | null }): string;
  /** Zeros the key; the object is unusable afterwards. */
  destroy(): void;
}
/** The public half of a SigningKey. */
export class VerifyKey {
  /** A verify key from public key bytes (algorithm default ed25519). */
  static fromBytes(publicKey: Bytes, opts?: { algorithm?: SignatureAlgorithmRef }): VerifyKey;
  /** A verify key from hex (algorithm default ed25519). */
  static fromHex(hex: string, opts?: { algorithm?: SignatureAlgorithmRef }): VerifyKey;
  /** The public key bytes. */
  readonly publicKey: Buffer;
  /** The SignatureAlgorithm value. */
  readonly algorithm: number;
  /** The key as a verifying Recipe SignatureScheme. */
  readonly scheme: SignatureScheme;
  /** Whether signature is valid over message. */
  verify(message: Bytes, signature: Bytes): boolean;
  /** Verifies a string against a base64 signature from SigningKey.signText. */
  verifyText(message: string, signatureBase64: string): boolean;
}
/** A signing key pair: Ed25519 by default, or the Ed25519 + ML-DSA-65 hybrid. */
export class SigningKey {
  /** A fresh pair (algorithm default ed25519). */
  static generate(opts?: { algorithm?: SignatureAlgorithmRef }): SigningKey;
  /** Wraps existing key bytes (copied). */
  static fromBytes(o: { secretKey: Bytes; publicKey: Bytes; algorithm?: SignatureAlgorithmRef }): SigningKey;
  /** The public key bytes. */
  readonly publicKey: Buffer;
  /** The secret key bytes; keep them private. */
  readonly secretKey: Buffer;
  /** The SignatureAlgorithm value. */
  readonly algorithm: number;
  /** The verification half, safe to hand to anyone. */
  readonly verifyKey: VerifyKey;
  /** The key as a signing and verifying Recipe SignatureScheme. */
  readonly scheme: SignatureScheme;
  /** A signature over message. */
  sign(message: Bytes): Buffer;
  /** Signs a string; returns the signature as base64. */
  signText(message: string): string;
  /** Whether signature is valid over message. */
  verify(message: Bytes, signature: Bytes): boolean;
  /** Zeros the secret key. */
  destroy(): void;
}
/** The X25519 + ML-KEM-768 hybrid key pair with one-call public-key encryption. */
export class KemKeyPair {
  /** A fresh pair. */
  static generate(): KemKeyPair;
  /** Wraps existing key bytes (copied). */
  static fromBytes(o: { publicKey: Bytes; secretKey: Bytes }): KemKeyPair;
  /** Sender: agrees a key with the owner of recipientPublicKey; send ciphertext and use key. */
  static encapsulate(recipientPublicKey: Bytes): { ciphertext: Buffer; key: SymmetricKey };
  /**
   * A self-contained blob only the owner of recipientPublicKey opens: the KEM ciphertext length (4 bytes,
   * big-endian), the KEM ciphertext and the committing AEAD body.
   */
  static encryptFor(recipientPublicKey: Bytes, plaintext: Bytes, opts?: { aad?: Bytes | null }): Buffer;
  /** encryptFor on a string; returns base64. */
  static encryptTextFor(recipientPublicKey: Bytes, text: string, opts?: { aad?: string | null }): string;
  /** The public key to publish. */
  readonly publicKey: Buffer;
  /** The secret key; keep it private. */
  readonly secretKey: Buffer;
  /** Recipient: recovers the key agreed by encapsulate. */
  decapsulate(ciphertext: Bytes): SymmetricKey;
  /** Opens an encryptFor blob; throws on a malformed blob or any mismatch. */
  decrypt(blob: Bytes, opts?: { aad?: Bytes | null }): Buffer;
  /** Opens encryptTextFor output back to the string. */
  decryptText(b64: string, opts?: { aad?: string | null }): string;
  /** Zeros the secret key; the pair cannot decapsulate afterwards. */
  destroy(): void;
}
/** Easy-mode entry points: keys and passwords with the safe choices built in. */
export const easy: {
  /** SymmetricKey.generate(). */
  symmetricKey(): SymmetricKey;
  /** SymmetricKey.fromPassphrase. */
  symmetricKeyFromPassphrase(passphrase: Bytes, opts: { salt: Bytes; profile?: SecurityProfileName; ops?: number; memoryBytes?: number }): SymmetricKey;
  /** SymmetricKey.fromPassphraseBytes. */
  symmetricKeyFromPassphraseBytes(passphrase: Bytes, opts: { salt: Bytes; profile?: SecurityProfileName; ops?: number; memoryBytes?: number }): SymmetricKey;
  /** SigningKey.generate. */
  signingKey(opts?: { algorithm?: SignatureAlgorithmRef }): SigningKey;
  /** KemKeyPair.generate(). */
  kemKeyPair(): KemKeyPair;
  /** A fresh sealed-messaging Identity (Flagship by default, Fortress for the strongest tier). */
  identity(tier?: number): Identity;
  /** n random bytes. */
  randomBytes(n: number): Buffer;
  /** n random bytes as hex. */
  randomHex(n: number): string;
  /** An opaque URL-safe random token, base64url of bytes random bytes (default 32). */
  token(bytes?: number): string;
  /** Hashes a password for storage (an Argon2id PHC string) at the profile's cost. */
  hashPassword(password: Bytes, opts?: { profile?: SecurityProfileName }): string;
  /** hashPassword for a password given as bytes. */
  hashPasswordBytes(password: Bytes, opts?: { profile?: SecurityProfileName }): string;
  /** Checks a password against a PHC string. */
  verifyPassword(password: Bytes, phc: string): boolean;
  /** verifyPassword for a password given as bytes. */
  verifyPasswordBytes(password: Bytes, phc: string): boolean;
  /** SHA-256 of a string as hex; for anything security-sensitive use a MAC or a signature. */
  sha256Hex(text: string): string;
  /** symmetricKeyFromPassphrase on the worker thread. */
  symmetricKeyFromPassphraseAsync(passphrase: Bytes, opts: { salt: Bytes; profile?: SecurityProfileName; ops?: number; memoryBytes?: number }): Promise<SymmetricKey>;
  /** hashPassword on the worker thread. */
  hashPasswordAsync(password: Bytes, opts?: { profile?: SecurityProfileName }): Promise<string>;
  /** verifyPassword on the worker thread. */
  verifyPasswordAsync(password: Bytes, phc: string): Promise<boolean>;
};
/** Bytes as lowercase hex. */
export function toHex(b: Bytes): string;
/** Bytes from hex, optionally 0x-prefixed; TypeError for anything else. */
export function fromHex(s: string): Buffer;
/** Bytes as base64. */
export function toBase64(b: Bytes): string;
/** Bytes from base64. */
export function fromBase64(s: string): Buffer;
/** Bytes as unpadded base64url. */
export function toBase64Url(b: Bytes): string;
/** Bytes from base64url. */
export function fromBase64Url(s: string): Buffer;
/** A string as UTF-8 bytes. */
export function utf8Bytes(s: string): Buffer;
/** UTF-8 bytes as a string. */
export function utf8Text(b: Bytes): string;
/** Constant-time equality, for tags, MACs and tokens. */
export function constantTimeEquals(a: Bytes, b: Bytes): boolean;

/* Off the main thread. */
/** The promise-returning form of a function type F, as the worker-thread functions have it. */
export type Awaited1<F> = F extends (...a: infer A) => infer R ? (...a: A) => Promise<R> : never;
/** cipherbird.async.<method>(...args) runs any data-in, data-out method on one worker thread. */
export const async: {
  /** Runs method, a dotted path into the API such as 'suite2Seal' or 'Fips.digest', on the worker. */
  run(method: string, ...args: unknown[]): Promise<unknown>;
  /** Ends the worker; it restarts on the next call. */
  close(): Promise<number>;
  /** Whether a worker is currently alive. */
  readonly alive: boolean;
} & { [method: string]: (...args: unknown[]) => Promise<any> };
/** async.run as a flat function: runs a data-in, data-out method on the worker thread. */
export function runAsync(method: string, ...args: unknown[]): Promise<unknown>;
/** mlDsaKeygen on the worker thread. */
export const mlDsaKeygenAsync: Awaited1<typeof mlDsaKeygen>;
/** slhDsaKeygen on the worker thread. */
export const slhDsaKeygenAsync: Awaited1<typeof slhDsaKeygen>;
/** hybridSigSign on the worker thread. */
export const hybridSigSignAsync: Awaited1<typeof hybridSigSign>;
/** keyFromBytes on the worker thread. */
export const keyFromBytesAsync: Awaited1<typeof keyFromBytes>;
/** mlDsaSign on the worker thread. */
export const mlDsaSignAsync: Awaited1<typeof mlDsaSign>;
/** slhDsaSign on the worker thread. */
export const slhDsaSignAsync: Awaited1<typeof slhDsaSign>;
/** stegoEmbedBytes on the worker thread. */
export const stegoEmbedBytesAsync: Awaited1<typeof stegoEmbedBytes>;
/** stegoEmbedEncryptedBytes on the worker thread. */
export const stegoEmbedEncryptedBytesAsync: Awaited1<typeof stegoEmbedEncryptedBytes>;
/** stegoExtractBytes on the worker thread. */
export const stegoExtractBytesAsync: Awaited1<typeof stegoExtractBytes>;
/** stegoExtractDecryptBytes on the worker thread. */
export const stegoExtractDecryptBytesAsync: Awaited1<typeof stegoExtractDecryptBytes>;
/** suite2Open on the worker thread. */
export const suite2OpenAsync: Awaited1<typeof suite2Open>;
/** suite2Seal on the worker thread. */
export const suite2SealAsync: Awaited1<typeof suite2Seal>;
/** argon2idDerive on the worker thread. */
export const argon2idDeriveAsync: Awaited1<typeof argon2idDerive>;
/** argon2idHashStr on the worker thread. */
export const argon2idHashStrAsync: Awaited1<typeof argon2idHashStr>;
/** argon2idVerifyStr on the worker thread. */
export const argon2idVerifyStrAsync: Awaited1<typeof argon2idVerifyStr>;

/* Tokens: the generic API for every format (docs/TOKEN_API.md), PASETO v4.local and cb1 by name, keyed BLAKE2b. */
/**
 * The token result codes of the 1.x API: ok 0, invalid -1, argument -2, internal -3, unavailable -4 and format -5.
 */
export const TokenStatus: { readonly ok: 0; readonly invalid: -1; readonly argument: -2; readonly internal: -3; readonly unavailable: -4; readonly format: -5 };
/** One entry of the engine's token table. A format is named by its token header without the trailing dot. */
export interface TokenFormat {
  /** The format name, the token header without the trailing dot, such as 'v4.local'. */
  format: string;
  /** 'local' encrypts under a shared key; 'public' signs and verifies with a key pair. */
  purpose: 'local' | 'public';
  /** 'PASETO v4' or 'library-native'. */
  standard: string;
  /** The shared key length of a local format. */
  key_bytes: number;
  /** The public key length of a public format. */
  public_key_bytes: number;
  /** The secret key length of a public format. */
  secret_key_bytes: number;
  /** The signature length of a public format. */
  signature_bytes: number;
  /** The largest payload, footer or implicit assertion the format accepts. */
  max_input_bytes: number;
  /** Whether this engine's build profile carries the format. */
  available: boolean;
}
/** The generic token API: every format by name. A ".local" format encrypts under a shared key; a ".public" format signs with the secret half of a pair and verifies with the public half. The caller always names the format it expects; a token whose header differs is invalid. */
export const Tokens: {
  /** Every format the engine knows, available or not. */
  formats(): TokenFormat[];
  /**
   * The exact token length for a payload and footer; 0 for an unknown or unavailable format or a length over the
   * maximum.
   */
  issueLen(format: string, payloadLen: number, footerLen?: number): number;
  /** The output capacity accept needs for a token of tokenLen bytes; 0 when no valid token has that length. */
  acceptCap(format: string, tokenLen: number): number;
  /** A fresh key for format: secretKey, and publicKey (null for a local format). */
  keygen(format: string): { secretKey: Buffer; publicKey: Buffer | null };
  /**
   * Issues a token: encrypts payload under key (local) or signs it with the secret key (public). The footer travels
   * in clear and is authenticated; implicit is authenticated but never stored.
   */
  issue(format: string, key: Bytes, payload: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
  /**
   * Decrypts or verifies a token of the named format and returns the payload; every token-dependent failure, a
   * different header included, throws one invalid-token error.
   */
  accept(format: string, token: string, key: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
  /** The header as a format name, UNVERIFIED; '' when the text has no header of the known shape. */
  peekFormat(token: string): string;
  /** The decoded footer, UNVERIFIED; null when the token has none. */
  peekFooter(token: string): Buffer | null;
};
/** Tokens.formats as a flat function. */
export function tokenFormats(): TokenFormat[];
/** Tokens.keygen as a flat function. */
export function tokenKeygen(format: string): { secretKey: Buffer; publicKey: Buffer | null };
/** Tokens.issue as a flat function. */
export function tokenIssue(format: string, key: Bytes, payload: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
/** Tokens.accept as a flat function. */
export function tokenAccept(format: string, token: string, key: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
/** Tokens.peekFormat as a flat function. */
export function tokenPeekFormat(token: string): string;
/** Tokens.peekFooter as a flat function. */
export function tokenPeekFooter(token: string): Buffer | null;
/** PASETO v4.local, conformant to the PASETO v4 specification. Tokens are ASCII strings. */
export const Paseto: {
  /** The key length: 32 bytes. */
  readonly V4_LOCAL_KEY_BYTES: 32;
  /** The exact token length for msgLen and footerLen; 0 when either exceeds the maximum. */
  v4LocalEncryptLen(msgLen: number, footerLen?: number): number;
  /** The output capacity for a token of tokenLen bytes; 0 for a length no valid token has. */
  v4LocalDecryptCap(tokenLen: number): number;
  /**
   * Seals message under a 32-byte key with a fresh nonce; the footer travels in clear and is authenticated, implicit
   * is authenticated but never stored.
   */
  v4LocalEncrypt(key: Bytes, message: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
  /**
   * Opens a token; expectedFooter and implicit must match exactly, the tag is checked in constant time before
   * decrypting, and every failure throws one invalid-token error.
   */
  v4LocalDecrypt(token: string, key: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
};
/** CipherBird tokens, version 1: v4.local with BLAKE3, v4.public with the Ed25519 + ML-DSA-65 hybrid signature. */
export const Cb1: {
  /**
   * Key and signature lengths: a 32-byte local key, a 1984-byte public and 4096-byte secret hybrid key, a 3373-byte
   * signature.
   */
  readonly LOCAL_KEY_BYTES: 32; readonly PUBLIC_KEY_BYTES: 1984; readonly SECRET_KEY_BYTES: 4096; readonly SIGNATURE_BYTES: 3373;
  /** The exact cb1.local token length for msgLen and footerLen; 0 when either exceeds the maximum. */
  localEncryptLen(msgLen: number, footerLen?: number): number;
  /** The output capacity for a cb1.local token of tokenLen bytes; 0 for a length no valid token has. */
  localDecryptCap(tokenLen: number): number;
  /** cb1.local: v4.local with BLAKE3 in place of BLAKE2b, under a 32-byte key. */
  localEncrypt(key: Bytes, message: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
  /** Opens a cb1.local token under the v4LocalDecrypt contract. */
  localDecrypt(token: string, key: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
  /** The exact cb1.public token length for msgLen and footerLen; 0 when either exceeds the maximum. */
  publicSignLen(msgLen: number, footerLen?: number): number;
  /** The output capacity for a cb1.public token of tokenLen bytes; 0 for a length no valid token has. */
  publicVerifyCap(tokenLen: number): number;
  /** cb1.public: signs with a 4096-byte hybridSigKeygen secret key; the footer is signed and sent in clear. */
  publicSign(secretKey: Bytes, message: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
  /**
   * Verifies a cb1.public token with the 1984-byte public key and returns the message; every failure throws one
   * invalid-token error.
   */
  publicVerify(token: string, publicKey: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
};
/** @deprecated Tokens.issue("v4.local", ...) is the same call. */
export function pasetoV4LocalEncrypt(key: Bytes, message: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
/** @deprecated Tokens.accept("v4.local", ...) is the same call. */
export function pasetoV4LocalDecrypt(token: string, key: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
/** @deprecated Tokens.issue("cb1.local", ...) is the same call. */
export function cb1LocalEncrypt(key: Bytes, message: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
/** @deprecated Tokens.accept("cb1.local", ...) is the same call. */
export function cb1LocalDecrypt(token: string, key: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
/** @deprecated Tokens.issue("cb1.public", ...) is the same call. */
export function cb1PublicSign(secretKey: Bytes, message: Bytes, footer?: Bytes | null, implicit?: Bytes | null): string;
/** @deprecated Tokens.accept("cb1.public", ...) is the same call. */
export function cb1PublicVerify(token: string, publicKey: Bytes, expectedFooter?: Bytes | null, implicit?: Bytes | null): Buffer;
/** BLAKE2b computed natively at outLen bytes (1 to 64), unkeyed or with a 16 to 64 byte key. */
export function blake2bKeyed(msg: Bytes, key?: Bytes | null, outLen?: number): Buffer;
/** blake2bKeyed written into out, whose length selects the digest length; returns out. */
export function blake2bKeyedInto(out: Buffer, msg: Bytes, key?: Bytes | null): Buffer;
/** Engine return codes of the zstd refusals. */
export const ZstdRefusal: Readonly<{
  malformed: -2; tooLarge: -3; noContentSize: -4; trailingData: -5; frameCount: -6; dictionary: -7;
}>;
/** The flag bits of cipherbird_zstd_decompress. */
export const ZstdFlags: Readonly<{ oneFrame: 1; requireContentSize: 2 }>;
/** A zstd input the engine refused: status as on every CipherBirdError, refusal the ZstdRefusal key and code its 1.x value. */
export class ZstdError extends CipherBirdError {
  /** The 1.x return code: a ZstdRefusal value, -1 for a bad argument, -8 for an internal failure. */
  readonly code: number;
  /** The ZstdRefusal key, or null for an argument or memory failure. */
  readonly refusal: keyof typeof ZstdRefusal | null;
}
/**
 * Decompresses src, zstd frames (RFC 8878), into at most maxOutput bytes. With oneFrame it must be exactly
 * one zstd frame (a cipherpack chunk: oneFrame and maxOutput = chunk_size); with requireContentSize every
 * frame must declare its size. Throws ZstdError naming the refusal.
 */
export function zstdDecompress(
  src: Bytes, maxOutput: number, o?: { oneFrame?: boolean; requireContentSize?: boolean },
): Buffer;
/**
 * The token API grouped as in the Dart packages: the generic calls, Paseto, Cb1 and the deprecated per-format calls.
 */
export const tokens: {
  formats: typeof tokenFormats; keygen: typeof tokenKeygen; issue: typeof tokenIssue; accept: typeof tokenAccept;
  peekFormat: typeof tokenPeekFormat; peekFooter: typeof tokenPeekFooter;
  paseto: typeof Paseto;
  cb1: typeof Cb1;
  v4LocalEncrypt: typeof pasetoV4LocalEncrypt; v4LocalDecrypt: typeof pasetoV4LocalDecrypt;
  cb1LocalEncrypt: typeof cb1LocalEncrypt; cb1LocalDecrypt: typeof cb1LocalDecrypt;
  cb1PublicSign: typeof cb1PublicSign; cb1PublicVerify: typeof cb1PublicVerify;
};

/* Domain namespaces, the same grouping as the Dart packages. */
/**
 * Hashes, MACs and KDFs grouped by domain. Each member forwards to the flat function of the same name, with an
 * options object in place of trailing optional arguments; the *Bytes forms are the same calls.
 */
export const hash: {
  blake3Hasher(o?: { key?: Bytes | null }): Blake3Hasher;
  blake2b(msg: Bytes, key?: Bytes | null): Buffer;
  sha256(msg: Bytes): Buffer; sha512(msg: Bytes): Buffer;
  hmacSha512(msg: Bytes, key: Bytes): Buffer; hmacSha512Verify(msg: Bytes, mac: Bytes, key: Bytes): boolean;
  argon2idHashStr(password: Bytes, o?: { ops?: number; mem?: number }): string;
  argon2idVerifyStr(password: Bytes, phc: string): boolean;
  argon2idDerive(password: Bytes, salt: Bytes, o?: { keyLen?: number; ops?: number; mem?: number }): Buffer;
  argon2idHashStrBytes(password: Bytes, o?: { ops?: number; mem?: number }): string;
  argon2idVerifyStrBytes(password: Bytes, phc: string): boolean;
  argon2idDeriveBytes(password: Bytes, salt: Bytes, o?: { keyLen?: number; ops?: number; mem?: number }): Buffer;
  blake3(msg: Bytes, o?: { outLen?: number }): Buffer;
  blake3Keyed(msg: Bytes, key: Bytes, o?: { outLen?: number }): Buffer;
  blake3DeriveKey(context: string, ikm: Bytes, o?: { outLen?: number }): Buffer;
  hmacSha256(msg: Bytes, key: Bytes): Buffer; hmacSha256Verify(msg: Bytes, mac: Bytes, key: Bytes): boolean;
  hkdfExtract(ikm: Bytes, o?: { salt?: Bytes | null }): Buffer;
  hkdfExpand(prk: Bytes, o?: { info?: Bytes | null; outLen?: number }): Buffer;
  hkdfDerive(ikm: Bytes, o?: { salt?: Bytes | null; info?: Bytes | null; outLen?: number }): Buffer;
  keccak256(msg: Bytes): Buffer; ripemd160(msg: Bytes): Buffer; secureEqual(a: Bytes, b: Bytes): boolean;
  blake2bKeyed(msg: Bytes, key?: Bytes | null, o?: { outLen?: number }): Buffer;
  blake2bKeyedInto(out: Buffer, msg: Bytes, key?: Bytes | null): Buffer;
};
/** Symmetric encryption grouped by domain; each member forwards to the flat function of the same name. */
export const aead: {
  symKeygen(): Buffer;
  xchacha20Encrypt(pt: Bytes, key: Bytes, aad?: Bytes | null): Buffer; xchacha20Decrypt(ct: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
  aes256gcmEncrypt(pt: Bytes, key: Bytes, aad?: Bytes | null): Buffer; aes256gcmDecrypt(ct: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
  aes256gcmAvailable(): boolean;
  streamEncrypt(key: Bytes, chunks: Bytes[]): { header: Buffer; chunks: Buffer[] };
  streamDecrypt(key: Bytes, header: Bytes, chunks: Bytes[]): Buffer[];
  committingEncrypt(pt: Bytes, key: Bytes, aad?: Bytes | null): Buffer; committingDecrypt(ct: Bytes, key: Bytes, aad?: Bytes | null): Buffer;
};
/**
 * Ed25519, X25519, box and sealed box grouped by domain; each member forwards to the flat function of the same name.
 */
export const asym: {
  ed25519Keygen(): KeyPair; ed25519KeygenFromSeed(seed: Bytes): KeyPair;
  ed25519Sign(msg: Bytes, sk: Bytes): Buffer; ed25519Verify(msg: Bytes, sig: Bytes, pk: Bytes): boolean;
  x25519Keygen(): KeyPair; x25519SharedSecret(sk: Bytes, pk: Bytes): Buffer;
  boxKeygen(): KeyPair; boxEncrypt(pt: Bytes, recipientPub: Bytes, senderSec: Bytes): Buffer; boxDecrypt(ct: Bytes, senderPub: Bytes, recipientSec: Bytes): Buffer;
  sealedboxEncrypt(pt: Bytes, recipientPub: Bytes): Buffer; sealedboxDecrypt(ct: Bytes, recipientPub: Bytes, recipientSec: Bytes): Buffer;
};
/** BLS12-381 signatures grouped by domain; each member forwards to the bls* flat function. */
export const bls: {
  keygen(): KeyPair; sign(msg: Bytes, sk: Bytes): Buffer; verify(msg: Bytes, sig: Bytes, pk: Bytes): boolean;
  keygenFromIkm(ikm: Bytes): KeyPair; aggregate(sigs: Bytes[]): Buffer; aggregateVerify(msgs: Bytes[], pks: Bytes[], agg: Bytes): boolean;
};
/**
 * Vaults, packets and MolecularVault grouped by domain; each member forwards to the flat function of the same name,
 * with an options object for the optional arguments.
 */
export const vault: {
  vaultCreate(masterKey: Bytes, o?: { kdfPreset?: number }): Handle;
  vaultFromEntropy(entropy: Handle, o?: { kdf?: number }): Handle;
  vaultSeal(v: Handle, pt: Bytes, aad?: string): Packet;
  vaultSealBoosted(v: Handle, pt: Bytes, aad: string, boost: Handle): Packet;
  vaultOpen(v: Handle, pkt: Packet, aad?: string): Buffer;
  vaultOpenBoosted(v: Handle, pkt: Packet, aad: string, boost: Handle): Buffer;
  vaultPublicKey(v: Handle): Buffer;
  packetSerialise(pkt: Packet): Buffer; packetDeserialise(data: Bytes): Packet;
  vaultFree(v: Handle): void;
  asymBundleGenerate(): AsymBundle;
  asymVaultSeal(sender: AsymBundle, recipientBoxPub: Bytes, pt: Bytes, aad?: string): Packet;
  asymVaultOpen(pkt: Packet, recipient: AsymBundle, senderSignPub: Bytes, aad?: string): Buffer;
  molecularSeal(pt: Bytes, passphrase: Bytes, o?: { aad?: Bytes | null; ops?: number; mem?: number }): Buffer;
  molecularOpen(env: Bytes, passphrase: Bytes, o?: { aad?: Bytes | null }): Buffer;
  molecularSealWithKey(pt: Bytes, masterKey: Bytes, o?: { aad?: Bytes | null }): Buffer;
  molecularOpenWithKey(env: Bytes, masterKey: Bytes, o?: { aad?: Bytes | null }): Buffer;
};
/**
 * Keyring calls grouped by domain; each member forwards to the keyring* flat function, and the *Bytes forms are the
 * same calls.
 */
export const keyring: {
  create(): Handle;
  addDeviceSlot(kr: Handle, factor: Bytes): boolean;
  addPassphraseSlot(kr: Handle, passphrase: Bytes, kdf?: number): boolean;
  addPassphraseSlotBytes(kr: Handle, passphrase: Bytes, kdf?: number): boolean;
  slotCount(kr: Handle): number; serialise(kr: Handle): Buffer; deserialise(blob: Bytes): Handle;
  unlockWithDevice(kr: Handle, factor: Bytes): Buffer;
  unlockWithPassphrase(kr: Handle, passphrase: Bytes): Buffer;
  unlockWithPassphraseBytes(kr: Handle, passphrase: Bytes): Buffer;
  free(kr: Handle): void; removeSlot(kr: Handle, index: number): boolean;
  addHardwareSlot(kr: Handle, keyId: Bytes): Buffer;
  setHardwareBlob(kr: Handle, index: number, blob: Bytes): boolean;
  slotType(kr: Handle, index: number): number;
  hardwareSlot(kr: Handle, index: number): { keyId: Buffer; blob: Buffer };
  unlockWithHardware(kr: Handle, index: number, factor: Bytes): Buffer;
};
/**
 * Media entropy grouped by domain; each member forwards to the entropy* flat function or to the flat function of the
 * same name.
 */
export const entropy: {
  fromFile(p: string): Handle; fromFileDeterministic(p: string): Handle;
  fromFiles(paths: string[]): Handle; fromFilesDeterministic(paths: string[]): Handle;
  fromFileWithPolicy(p: string, policy?: EntropyPolicy): Handle;
  fromBytes(bytes: Bytes, policy?: EntropyPolicy & { extension?: string }): Handle;
  deriveAll(h: Handle): DerivedKeys; symmetricKey(h: Handle): Buffer; raw(h: Handle): Buffer; boost(h: Handle): Buffer;
  info(h: Handle): EntropyInfo; asymBundle(h: Handle): AsymBundle; refresh(h: Handle): void; free(h: Handle): void;
  keyFromFile(p: string): Buffer; keyFromBytes(bytes: Bytes): Buffer;
  sealFromFile(p: string, plaintext: string, aad?: string): Packet; openFromFile(p: string, pkt: Packet, aad?: string): Buffer;
  sealWithBytes(bytes: Bytes, plaintext: string, aad?: string): Packet; openWithBytes(bytes: Bytes, pkt: Packet, aad?: string): Buffer;
  assessFileHealth(p: string, o?: { maxBytes?: number; floorBitsPerByte?: number }): HealthReport;
  assessHealthOf(bytes: Bytes, o?: { maxBytes?: number; floorBitsPerByte?: number }): HealthReport;
};
/**
 * Steganography on files and bytes grouped by domain; each member forwards to the stego* flat function or to
 * StegoAdvanced.
 */
export const stego: {
  embed(coverPath: string, payload: Bytes, outputPath: string): void;
  extract(stegoPath: string): Buffer;
  capacity(coverPath: string): number;
  embedKeyed(coverPath: string, payload: Bytes, outputPath: string, key: Bytes): void;
  extractKeyed(stegoPath: string, key: Bytes): Buffer;
  embedEncrypted(coverPath: string, plaintext: Bytes, outputPath: string, masterKey: Bytes): void;
  extractDecrypt(stegoPath: string, masterKey: Bytes): Buffer;
  inspect(p: string): FileInspection; detectHidden(p: string): HiddenDataReport; contentDigest(p: string): Buffer;
  embedBytes(cover: Bytes, format: MediaFormatRef, payload: Bytes): Buffer;
  extractBytes(stego: Bytes, format: MediaFormatRef): Buffer;
  capacityOf(cover: Bytes, format: MediaFormatRef): number;
  inspectBytes(bytes: Bytes, format: MediaFormatRef): FileInspection;
  detectHiddenBytes(bytes: Bytes, format: MediaFormatRef): HiddenDataReport;
  contentDigestOf(bytes: Bytes, format: MediaFormatRef): Buffer;
  embedKeyedBytes(cover: Bytes, format: MediaFormatRef, payload: Bytes, key: Bytes): Buffer;
  extractKeyedBytes(stego: Bytes, format: MediaFormatRef, key: Bytes): Buffer;
  embedEncryptedBytes(cover: Bytes, format: MediaFormatRef, plaintext: Bytes, masterKey: Bytes): Buffer;
  extractDecryptBytes(stego: Bytes, format: MediaFormatRef, masterKey: Bytes): Buffer;
};
/** Composed together with the composed seals on bytes. */
export const composed: typeof Composed & {
  physicalSealBytes: typeof physicalSealBytes; physicalOpenBytes: typeof physicalOpenBytes;
  imageFactorSealBytes: typeof imageFactorSealBytes; imageFactorOpenBytes: typeof imageFactorOpenBytes;
  hpkeStegoSealBytes: typeof hpkeStegoSealBytes; hpkeStegoOpenBytes: typeof hpkeStegoOpenBytes;
};
/** Blockchain interop: Keccak-256, RIPEMD-160, secp256k1 and the EVM address of suiteEvmAddress. */
export const chain: {
  keccak256(msg: Bytes): Buffer; ripemd160(msg: Bytes): Buffer;
  secp256k1Keygen(): KeyPair; secp256k1Pubkey(sk: Bytes, o?: { compressed?: boolean }): Buffer;
  secp256k1Sign(digest: Bytes, sk: Bytes): Buffer; secp256k1Verify(digest: Bytes, sig: Bytes, pk: Bytes): boolean;
  secp256k1Recover(digest: Bytes, sig65: Bytes): Buffer; evmAddress(pk: Bytes): Buffer;
};
/**
 * The one-call suite seals grouped by domain; seal2, open2 and suiteOf are suite2Seal, suite2Open and suite2SuiteOf.
 */
export const suite: {
  sealPq(pt: Bytes, pk: Bytes, o?: { aad?: Bytes | null }): Buffer;
  sealPqSntrup(pt: Bytes, pk: Bytes, o?: { aad?: Bytes | null }): Buffer;
  openPq(env: Bytes, sk: Bytes, o?: { aad?: Bytes | null }): Buffer;
  sealSignedPq(pt: Bytes, pk: Bytes, signerSk: Bytes, o?: { aad?: Bytes | null }): Buffer;
  sealSignedPqSntrup(pt: Bytes, pk: Bytes, signerSk: Bytes, o?: { aad?: Bytes | null }): Buffer;
  openSignedPq(env: Bytes, sk: Bytes, signerPk: Bytes, o?: { aad?: Bytes | null }): Buffer;
  sealWithFile(pt: Bytes, p: string, o?: { aad?: Bytes | null }): Buffer;
  openWithFile(env: Bytes, p: string, o?: { aad?: Bytes | null }): Buffer;
  sealWithMedia(pt: Bytes, keyMedia: Bytes, o?: { aad?: Bytes | null }): Buffer;
  openWithMedia(env: Bytes, keyMedia: Bytes, o?: { aad?: Bytes | null }): Buffer;
  sealWithKeyringDevice(pt: Bytes, kr: Handle, factor: Bytes, o?: { aad?: Bytes | null }): Buffer;
  openWithKeyringDevice(env: Bytes, kr: Handle, factor: Bytes, o?: { aad?: Bytes | null }): Buffer;
  sealWithKeyringPassphrase(pt: Bytes, kr: Handle, pw: Bytes, o?: { aad?: Bytes | null }): Buffer;
  openWithKeyringPassphrase(env: Bytes, kr: Handle, pw: Bytes, o?: { aad?: Bytes | null }): Buffer;
  evmAddress(pk: Bytes): Buffer;
  sealThreshold(pt: Bytes, n: number, k: number, o?: { aad?: Bytes | null }): { envelope: Buffer; shares: Buffer[] };
  openThreshold(env: Bytes, shares: Bytes[], o?: { aad?: Bytes | null }): Buffer;
  seal2(pt: Bytes, recipientKemPublic: Bytes, signerSigSecret: Bytes, o?: { aad?: Bytes | null; suite?: number }): Buffer;
  open2(env: Bytes, recipientKemSecret: Bytes, recipientKemPublic: Bytes, signerSigPublic: Bytes, o?: { aad?: Bytes | null }): Buffer;
  suiteOf(env: Bytes): number;
};
/** Sealed messaging without an Identity object: the tier and the keys are passed on each call. */
export const sealed: {
  newIdentity(tier?: number): Identity;
  inspect(env: Bytes): SealedInfo;
  addressedTo(env: Bytes, recipientPublic: Bytes): boolean;
  seal(tier: number, pt: Bytes, recipientPublic: Bytes, senderSecret: Bytes, opts?: SealedOptions | null): Buffer;
  open(tier: number, env: Bytes, recipientSecret: Bytes, recipientPublic: Bytes, senderPublic: Bytes, opts?: SealedOptions | null): Buffer;
  sealerBegin(tier: number, recipientPublic: Bytes, senderSecret: Bytes, opts?: SealedOptions | null): SealedStreamSealer;
  openerBegin(tier: number, preamble: Bytes, recipientSecret: Bytes, recipientPublic: Bytes, senderPublic: Bytes, opts?: SealedOptions | null): SealedStreamOpener;
};
/** The Session v1 and v2 entry points grouped by domain. */
export const session: {
  generateSessionPrekey(): KeyPair;
  initiateSession(responderPrekeyPublic: Bytes): Session;
  acceptSession(handshake: Bytes, prekeyPublic: Bytes, prekeySecret: Bytes): Session;
  generateSession2Prekey: typeof generateSession2Prekey;
  verifySession2Prekey: typeof verifySession2Prekey;
  claimedSession2Initiator: typeof claimedSession2Initiator;
  initiateSession2: typeof initiateSession2;
  acceptSession2: typeof acceptSession2;
};
/** Post-quantum KEMs and signatures grouped by family; each member forwards to the flat function of that family. */
export const pq: {
  mlKem: { keygen(level?: number): KeyPair; encapsulate(pk: Bytes, level?: number): Encapsulation; decapsulate(ct: Bytes, sk: Bytes, level?: number): Buffer };
  mlDsa: { keygen(level?: number): KeyPair; sign(msg: Bytes, sk: Bytes, level?: number): Buffer; verify(msg: Bytes, sig: Bytes, pk: Bytes, level?: number): boolean };
  slhDsa: { keygen(level?: number, hash?: number): KeyPair; sign(msg: Bytes, sk: Bytes, level?: number, hash?: number): Buffer; verify(msg: Bytes, sig: Bytes, pk: Bytes, level?: number, hash?: number): boolean };
  hybridKem: { keygen(): KeyPair; encapsulate(pk: Bytes): Encapsulation; decapsulate(ct: Bytes, sk: Bytes): Buffer };
  hybridSig: { keygen(): KeyPair; sign(msg: Bytes, sk: Bytes): Buffer; verify(msg: Bytes, sig: Bytes, pk: Bytes): boolean };
  sntrup: { keygen(): KeyPair; encapsulate(pk: Bytes): Encapsulation; decapsulate(ct: Bytes, sk: Bytes): Buffer };
  xwing: typeof XWing;
};
/** Noise XX secure channels. */
export const channel: {
  /** noise() with named options. */
  create(o: { initiator: boolean; staticPublic: Bytes; staticSecret: Bytes; prologue?: Bytes | null }): Noise;
};
/** Frost under its namespace name. */
export const frost: typeof Frost;
/** Hpke under its namespace name. */
export const hpke: typeof Hpke;
/** Ecvrf under its namespace name. */
export const ecvrf: typeof Ecvrf;
/** Bbs under its namespace name. */
export const bbs: typeof Bbs;
/** Oprf under its namespace name. */
export const oprf: typeof Oprf;
/** Opaque under its namespace name. */
export const opaque: typeof Opaque;
/** Rng under its namespace name. */
export const rng: typeof Rng;
/** Fips under its namespace name. */
export const fips: typeof Fips;
