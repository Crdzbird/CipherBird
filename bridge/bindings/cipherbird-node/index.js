/*
 * CipherBird for Node.js: koffi FFI bindings over the CipherBird engine.
 *
 * The native engine is bundled in this package under prebuilds/<platform>-<arch>/
 * and loaded automatically; consumers never provide a path:
 *
 * const cipherbird = require('cipherbird');
 * cipherbird.sha256(Buffer.from('abc')).toString('hex');
 *
 * The bundled binary is self-contained (libsodium, liboqs, blst, OpenSSL and
 * BLAKE3 are linked statically) so nothing has to be installed on the
 * consumer's machine. CIPHERBIRD_LIBRARY points at another build for
 * development.
 */
'use strict';
const path = require('node:path');
const koffi = require('koffi');
const { Status, statusName, decorate, CipherBirdError } = require('./lib/errors');

/* Resolve the bundled native library for this platform and architecture. */
const fs = require('node:fs');
function resolveLibPath() {
  const override = process.env.CIPHERBIRD_LIBRARY || process.env.CRYPTOLIB_DYLIB;
  if (override) return override;
  const ext = process.platform === 'darwin' ? 'dylib'
            : process.platform === 'win32' ? 'dll'
            : 'so';
  const triple = `${process.platform}-${process.arch}`;
  const bundled = path.join(__dirname, 'prebuilds', triple, `libcipherbird.${ext}`);
  if (!fs.existsSync(bundled)) {
    throw new Error(`cipherbird: no bundled engine for ${triple} in this release; `
      + 'build libcipherbird from https://github.com/Crdzbird/CipherBird and point '
      + 'CIPHERBIRD_LIBRARY at it');
  }
  return bundled;
}

/*
 * Lazy native binding
 * The native library is loaded on FIRST USE (or warmed early via preload()),
 * never at require() time: so importing this module is cheap and never blocks
 * the event loop. All public methods are synchronous; the first one to run
 * triggers the (memoized) load. No `await` is ever required to call crypto.
 */
let _native = null;
/** The C ABI major version this package is written against (CIPHERBIRD_ABI_VERSION >> 16). */
const ABI_MAJOR = 4;
function ensureLoaded() {
  if (_native) return _native;
  const lib = koffi.load(resolveLibPath());
  const abi = lib.func('uint32_t cipherbird_abi_version()')() >>> 0;
  if ((abi >>> 16) !== ABI_MAJOR) {
    throw new Error(`cipherbird: the engine speaks C ABI ${abi >>> 16}.${abi & 0xffff}; this package needs ABI ${ABI_MAJOR}`);
  }

  /* Structs (registered once, on first load). */
  const CryptoBuffer = koffi.struct('CryptoBuffer', { data: 'void *', len: 'size_t' });
  koffi.struct('CryptoPacket', { ciphertext: CryptoBuffer, signature: CryptoBuffer, kdf_salt: CryptoBuffer });
  koffi.struct('CryptoKeyPair', { public_key: CryptoBuffer, secret_key: CryptoBuffer });
  koffi.struct('CryptoAsymBundle', { box_public: CryptoBuffer, box_secret: CryptoBuffer, sign_public: CryptoBuffer, sign_secret: CryptoBuffer });
  koffi.struct('CryptoKemEncapsResult', { ciphertext: CryptoBuffer, shared_secret: CryptoBuffer });
  koffi.struct('CryptoDerivedKeys', { symmetric_key: CryptoBuffer, vault_master_key: CryptoBuffer, signing_seed: CryptoBuffer, box_seed: CryptoBuffer, stream_key: CryptoBuffer, raw_entropy: CryptoBuffer });
  koffi.struct('CryptoEntropyInfo', { path: 'void *', file_size: 'uint64_t', chunks_read: 'uint64_t', entropy_bits: 'double' });
  koffi.struct('CryptoFileInspection', { parses: 'int', format: 'uint8', ext_matches: 'int', width: 'uint64_t', height: 'uint64_t', file_size: 'uint64_t', detail: 'void *' });
  koffi.struct('CryptoHiddenDataReport', { cipherbird_payload: 'int', lsb_chi_square: 'double', lsb_embedding_likelihood: 'double', samples_analysed: 'uint64_t', note: 'void *' });
  koffi.struct('CryptoHealthReport', { min_entropy_per_byte: 'double', longest_run: 'uint64_t', max_window_count: 'uint64_t', rct_passed: 'int', apt_passed: 'int' });
  koffi.struct('CryptoSealedInfo', { ok: 'uint8', version: 'uint8', suite: 'uint8', streaming: 'uint8', fingerprint: koffi.array('uint8', 16), kem_ciphertext_len: 'size_t' });
  koffi.struct('CryptoFrostKeyGen', { group_public_key: CryptoBuffer, secret_shares: CryptoBuffer, public_shares: CryptoBuffer, count: 'size_t' });
  koffi.struct('CryptoFrostCommit', { hiding_nonce: CryptoBuffer, binding_nonce: CryptoBuffer, hiding_commit: CryptoBuffer, binding_commit: CryptoBuffer });
  koffi.struct('CryptoOprfBlind', { blind: CryptoBuffer, blinded_element: CryptoBuffer });
  koffi.struct('CryptoOpaqueRecord', { record: CryptoBuffer, export_key: CryptoBuffer });
  koffi.struct('CryptoOpaqueKe1', { ke1: CryptoBuffer, client_state: CryptoBuffer });
  koffi.struct('CryptoOpaqueKe2', { ke2: CryptoBuffer, server_state: CryptoBuffer });
  koffi.struct('CryptoOpaqueKe3', { ke3: CryptoBuffer, session_key: CryptoBuffer, export_key: CryptoBuffer });

  koffi.struct('CryptoHealthReport2', { min_entropy_per_byte: 'double', mcv_bits_per_byte: 'double', markov_bits_per_byte: 'double', floor_bits_per_byte: 'double', sample_bytes: 'uint64_t', longest_run: 'uint64_t', rct_cutoff: 'uint64_t', max_window_count: 'uint64_t', apt_cutoff: 'uint64_t', apt_window: 'uint64_t', rct_passed: 'int', apt_passed: 'int', summary: 'void *' });
  koffi.struct('CryptoLiveFeedReport', { accepted: 'int', credited_bits: 'double', credited_bits_total: 'double', ready: 'int', min_entropy_per_byte: 'double', longest_run: 'uint64_t', rct_cutoff: 'uint64_t', rct_passed: 'int', apt_passed: 'int', reason: 'void *' });
  koffi.struct('CryptoLiveStatus', { chunks_fed: 'uint64_t', chunks_accepted: 'uint64_t', chunks_rejected: 'uint64_t', bytes_fed: 'uint64_t', reseeds: 'uint64_t', credited_bits_total: 'double', credited_bits_since_reseed: 'double', min_credited_bits: 'double', ready: 'int', last_min_entropy_per_byte: 'double', last_longest_run: 'uint64_t', last_rct_cutoff: 'uint64_t', last_reason: 'void *' });
  koffi.struct('CryptoFipsStatus', { loaded: 'int', self_tests_passed: 'int', approved_mode: 'int', provider_name: 'void *', provider_version: 'void *', module_directory: 'void *', config_file: 'void *' });
  const f = (sig) => lib.func(sig);
  const native = {
  init: f('int cipherbird_init()'), lastError: f('const char *cipherbird_last_error()'),
  statusName: f('const char *cipherbird_status_name(int)'), version: f('const char *cipherbird_version()'),
  abiVersion: f('uint32_t cipherbird_abi_version()'), features: f('uint32_t cipherbird_features()'),
  fileInspectionFree: f('void cipherbird_file_inspection_free(CryptoFileInspection*)'),
  hiddenDataReportFree: f('void cipherbird_hidden_data_report_free(CryptoHiddenDataReport*)'),
  healthReportFree: f('void cipherbird_health_report_free(CryptoHealthReport*)'),
  healthReport2Free: f('void cipherbird_health_report2_free(CryptoHealthReport2*)'),
  liveFeedReportFree: f('void cipherbird_live_feed_report_free(CryptoLiveFeedReport*)'),
  liveStatusFree: f('void cipherbird_live_status_free(CryptoLiveStatus*)'),
  random: f('int cipherbird_random_bytes(size_t, _Out_ CryptoBuffer*)'),
  trueRandom: f('int cipherbird_true_random_bytes(size_t, _Out_ CryptoBuffer*)'),
  trueRandomAvailable: f('int cipherbird_true_random_available()'),
  sha256: f('int cipherbird_sha256(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sha512: f('int cipherbird_sha512(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  blake2b: f('int cipherbird_blake2b(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  blake3: f('int cipherbird_blake3(uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  hmac256: f('int cipherbird_hmac_sha256(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  hmac256v: f('int cipherbird_hmac_sha256_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  hkdf: f('int cipherbird_hkdf_derive(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  argonHash: f('int cipherbird_argon2id_hash_str(const char*, uint64_t, size_t, _Out_ CryptoBuffer*)'),
  argonVerify: f('int cipherbird_argon2id_verify_str(const char*, const char*)'),
  argonHashZ: f('int cipherbird_argon2id_hash_str(uint8_t*, uint64_t, size_t, _Out_ CryptoBuffer*)'),
  argonVerifyZ: f('int cipherbird_argon2id_verify_str(uint8_t*, const char*)'),
  symKeygen: f('int cipherbird_sym_keygen(_Out_ CryptoBuffer*)'),
  xEnc: f('int cipherbird_xchacha20_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  xDec: f('int cipherbird_xchacha20_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  aesAvail: f('int cipherbird_aes256gcm_available()'),
  aesEnc: f('int cipherbird_aes256gcm_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  aesDec: f('int cipherbird_aes256gcm_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  edKeygen: f('int cipherbird_ed25519_keygen(_Out_ CryptoKeyPair*)'),
  edSign: f('int cipherbird_ed25519_sign(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  edVerify: f('int cipherbird_ed25519_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  xKeygen: f('int cipherbird_x25519_keygen(_Out_ CryptoKeyPair*)'),
  xShared: f('int cipherbird_x25519_shared_secret(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  boxKeygen: f('int cipherbird_box_keygen(_Out_ CryptoKeyPair*)'),
  boxEnc: f('int cipherbird_box_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  boxDec: f('int cipherbird_box_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealEnc: f('int cipherbird_sealedbox_encrypt(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealDec: f('int cipherbird_sealedbox_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  vCreate: f('int cipherbird_vault_create(uint8_t*, size_t, int, _Out_ void**)'),
  vSeal: f('int cipherbird_vault_seal(void*, uint8_t*, size_t, const char*, _Out_ CryptoPacket*)'),
  vOpen: f('int cipherbird_vault_open(void*, CryptoPacket*, const char*, _Out_ CryptoBuffer*)'),
  vFree: f('void cipherbird_vault_free(void*)'),
  kemKeygen: f('int cipherbird_ml_kem_keygen(int, _Out_ CryptoKeyPair*)'),
  kemEncaps: f('int cipherbird_ml_kem_encapsulate(uint8_t*, size_t, int, _Out_ CryptoKemEncapsResult*)'),
  kemDecaps: f('int cipherbird_ml_kem_decapsulate(uint8_t*, size_t, uint8_t*, size_t, int, _Out_ CryptoBuffer*)'),
  hyKeygen: f('int cipherbird_hybrid_kem_keygen(_Out_ CryptoKeyPair*)'),
  hyEncaps: f('int cipherbird_hybrid_kem_encapsulate(uint8_t*, size_t, _Out_ CryptoKemEncapsResult*)'),
  hyDecaps: f('int cipherbird_hybrid_kem_decapsulate(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  snKeygen: f('int cipherbird_sntrup_x25519_keygen(_Out_ CryptoKeyPair*)'),
  snEncaps: f('int cipherbird_sntrup_x25519_encapsulate(uint8_t*, size_t, _Out_ CryptoKemEncapsResult*)'),
  snDecaps: f('int cipherbird_sntrup_x25519_decapsulate(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  dsaKeygen: f('int cipherbird_ml_dsa_keygen(int, _Out_ CryptoKeyPair*)'),
  dsaSign: f('int cipherbird_ml_dsa_sign(uint8_t*, size_t, uint8_t*, size_t, int, _Out_ CryptoBuffer*)'),
  dsaVerify: f('int cipherbird_ml_dsa_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, int)'),
  blsKeygen: f('int cipherbird_bls_keygen(_Out_ CryptoKeyPair*)'),
  blsSign: f('int cipherbird_bls_sign(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  blsVerify: f('int cipherbird_bls_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  krCreate: f('int cipherbird_keyring_create(_Out_ void**)'),
  krAddDev: f('int cipherbird_keyring_add_device_slot(void*, uint8_t*, size_t)'),
  krAddPw: f('int cipherbird_keyring_add_passphrase_slot(void*, const char*, int)'),
  krCount: f('size_t cipherbird_keyring_slot_count(void*)'),
  krSer: f('int cipherbird_keyring_serialise(void*, _Out_ CryptoBuffer*)'),
  krDeser: f('int cipherbird_keyring_deserialise(uint8_t*, size_t, _Out_ void**)'),
  krUnlockDev: f('int cipherbird_keyring_unlock_with_device(void*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  krUnlockPw: f('int cipherbird_keyring_unlock_with_passphrase(void*, const char*, _Out_ CryptoBuffer*)'),
  krAddPwZ: f('int cipherbird_keyring_add_passphrase_slot(void*, uint8_t*, int)'),
  krUnlockPwZ: f('int cipherbird_keyring_unlock_with_passphrase(void*, uint8_t*, _Out_ CryptoBuffer*)'),
  krFree: f('void cipherbird_keyring_free(void*)'),
  bufFree: f('void cipherbird_buffer_free(CryptoBuffer*)'),
  pktFree: f('void cipherbird_packet_free(CryptoPacket*)'),
  kpFree: f('void cipherbird_keypair_free(CryptoKeyPair*)'),
  kemFree: f('void cipherbird_kem_encaps_free(CryptoKemEncapsResult*)'),
  bundleFree: f('void cipherbird_bundle_free(CryptoAsymBundle*)'),
  derivedFree: f('void cipherbird_derived_keys_free(CryptoDerivedKeys*)'),
  entInfoFree: f('void cipherbird_entropy_info_free(CryptoEntropyInfo*)'),

  /* Hash / KDF */
  blake3Keyed: f('int cipherbird_blake3_keyed(uint8_t*, size_t, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  blake3Derive: f('int cipherbird_blake3_derive_key(const char*, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  hmac512: f('int cipherbird_hmac_sha512(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  hmac512v: f('int cipherbird_hmac_sha512_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  hkdfExtract: f('int cipherbird_hkdf_extract(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  hkdfExpand: f('int cipherbird_hkdf_expand(uint8_t*, size_t, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  argonDerive: f('int cipherbird_argon2id_derive(const char*, uint8_t*, size_t, size_t, uint64_t, size_t, _Out_ CryptoBuffer*)'),
  argonDeriveZ: f('int cipherbird_argon2id_derive(uint8_t*, uint8_t*, size_t, size_t, uint64_t, size_t, _Out_ CryptoBuffer*)'),

  /* Symmetric: committing AEAD + streaming */
  cmtEnc: f('int cipherbird_committing_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  cmtDec: f('int cipherbird_committing_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  streamEncCreate: f('int cipherbird_stream_enc_create(uint8_t*, _Out_ void**)'),
  streamEncHeader: f('int cipherbird_stream_enc_header(void*, _Out_ CryptoBuffer*)'),
  streamEncPush: f('int cipherbird_stream_enc_push(void*, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  streamEncFree: f('void cipherbird_stream_enc_free(void*)'),
  streamDecCreate: f('int cipherbird_stream_dec_create(uint8_t*, uint8_t*, _Out_ void**)'),
  streamDecPull: f('int cipherbird_stream_dec_pull(void*, uint8_t*, size_t, _Out_ uint8_t*, _Out_ CryptoBuffer*)'),
  streamDecFree: f('void cipherbird_stream_dec_free(void*)'),

  /* Asymmetric extras */
  edKeygenSeed: f('int cipherbird_ed25519_keygen_from_seed(uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  secureEqual: f('int cipherbird_secure_equal(uint8_t*, size_t, uint8_t*, size_t)'),

  /* Post-quantum: SLH-DSA + hybrid signatures */
  slhKeygen: f('int cipherbird_slh_dsa_keygen(int, int, _Out_ CryptoKeyPair*)'),
  slhSign: f('int cipherbird_slh_dsa_sign(uint8_t*, size_t, uint8_t*, size_t, int, int, _Out_ CryptoBuffer*)'),
  slhVerify: f('int cipherbird_slh_dsa_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, int, int)'),
  hsKeygen: f('int cipherbird_hybrid_sig_keygen(_Out_ CryptoKeyPair*)'),
  hsSign: f('int cipherbird_hybrid_sig_sign(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  hsVerify: f('int cipherbird_hybrid_sig_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),

  /* BLS extras */
  blsKeygenIkm: f('int cipherbird_bls_keygen_from_ikm(uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  blsAgg: f('int cipherbird_bls_aggregate(const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*)'),
  blsAggVerify: f('int cipherbird_bls_aggregate_verify(const uint8_t**, size_t*, const uint8_t**, size_t*, size_t, uint8_t*, size_t)'),

  /* Vault + packet serialisation */
  vFromEntropy: f('int cipherbird_vault_from_entropy(void*, int, _Out_ void**)'),
  vPubKey: f('int cipherbird_vault_public_key(void*, _Out_ CryptoBuffer*)'),
  vSealBoost: f('int cipherbird_vault_seal_boosted(void*, uint8_t*, size_t, const char*, void*, _Out_ CryptoPacket*)'),
  vOpenBoost: f('int cipherbird_vault_open_boosted(void*, CryptoPacket*, const char*, void*, _Out_ CryptoBuffer*)'),
  pktSer: f('int cipherbird_packet_serialise(CryptoPacket*, _Out_ CryptoBuffer*)'),
  pktDeser: f('int cipherbird_packet_deserialise(uint8_t*, size_t, _Out_ CryptoPacket*)'),

  /* Asymmetric vault */
  asymBundleGen: f('int cipherbird_asym_bundle_generate(_Out_ CryptoAsymBundle*)'),
  asymVSeal: f('int cipherbird_asym_vault_seal(CryptoAsymBundle*, uint8_t*, size_t, uint8_t*, size_t, const char*, _Out_ CryptoPacket*)'),
  asymVOpen: f('int cipherbird_asym_vault_open(CryptoPacket*, CryptoAsymBundle*, uint8_t*, size_t, const char*, _Out_ CryptoBuffer*)'),

  /* Keyring extra */
  krRemove: f('int cipherbird_keyring_remove_slot(void*, size_t)'),

  /* Media entropy */
  entFromFile: f('int cipherbird_entropy_from_file(const char*, _Out_ void**)'),
  entFromFileDet: f('int cipherbird_entropy_from_file_deterministic(const char*, _Out_ void**)'),
  entFromFiles: f('int cipherbird_entropy_from_files(const char**, size_t, _Out_ void**)'),
  entFromFilesDet: f('int cipherbird_entropy_from_files_deterministic(const char**, size_t, _Out_ void**)'),
  entDeriveAll: f('int cipherbird_entropy_derive_all(void*, _Out_ CryptoDerivedKeys*)'),
  entSymKey: f('int cipherbird_entropy_symmetric_key(void*, _Out_ CryptoBuffer*)'),
  entRaw: f('int cipherbird_entropy_raw(void*, _Out_ CryptoBuffer*)'),
  entBoost: f('int cipherbird_entropy_boost(void*, _Out_ CryptoBuffer*)'),
  entInfo: f('int cipherbird_entropy_info(void*, _Out_ CryptoEntropyInfo*)'),
  entRefresh: f('int cipherbird_entropy_refresh(void*)'),
  entAsymBundle: f('int cipherbird_entropy_asym_bundle(void*, _Out_ CryptoAsymBundle*)'),
  entFree: f('void cipherbird_entropy_free(void*)'),
  keyFromFile: f('int cipherbird_key_from_file(const char*, _Out_ CryptoBuffer*)'),
  sealFromFile: f('int cipherbird_seal_from_file(const char*, const char*, const char*, _Out_ CryptoPacket*)'),
  openFromFile: f('int cipherbird_open_from_file(const char*, CryptoPacket*, const char*, _Out_ CryptoBuffer*)'),

  /* EVM / Bitcoin interop */
  keccak: f('int cipherbird_keccak256(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  ripemd: f('int cipherbird_ripemd160(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  secpKeygen: f('int cipherbird_secp256k1_keygen(_Out_ CryptoKeyPair*)'),
  secpPub: f('int cipherbird_secp256k1_pubkey(uint8_t*, size_t, int, _Out_ CryptoBuffer*)'),
  secpSign: f('int cipherbird_secp256k1_sign(uint8_t*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  secpVerify: f('int cipherbird_secp256k1_verify(uint8_t*, uint8_t*, size_t, uint8_t*, size_t)'),
  secpRecover: f('int cipherbird_secp256k1_recover(uint8_t*, uint8_t*, _Out_ CryptoBuffer*)'),
  /* P-256 ECDSA with SHA-256 (ES256): raw r || s signatures, strict PKCS#8 import. */
  p256Available: f('int cipherbird_p256_available()'),
  p256Keygen: f('int cipherbird_p256_keygen(_Out_ CryptoKeyPair*)'),
  p256Pub: f('int cipherbird_p256_public_key(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  p256Sign: f('int cipherbird_p256_sign(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  p256Verify: f('int cipherbird_p256_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  p256Pkcs8Der: f('int cipherbird_p256_import_pkcs8_der(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  p256Pkcs8Pem: f('int cipherbird_p256_import_pkcs8_pem(uint8_t*, size_t, _Out_ CryptoBuffer*)'),

  /* Steganography */
  stegoEmbed: f('int cipherbird_stego_embed(const char*, uint8_t*, size_t, const char*)'),
  stegoExtract: f('int cipherbird_stego_extract(const char*, _Out_ CryptoBuffer*)'),
  stegoCapacity: f('int cipherbird_stego_capacity(const char*, _Out_ size_t*)'),

  /* MolecularVault */
  molSeal: f('int cipherbird_molecular_seal(uint8_t*, size_t, const char*, uint8_t*, size_t, uint64_t, size_t, _Out_ CryptoBuffer*)'),
  molOpen: f('int cipherbird_molecular_open(uint8_t*, size_t, const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  molSealZ: f('int cipherbird_molecular_seal(uint8_t*, size_t, uint8_t*, uint8_t*, size_t, uint64_t, size_t, _Out_ CryptoBuffer*)'),
  molOpenZ: f('int cipherbird_molecular_open(uint8_t*, size_t, uint8_t*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  molSealKey: f('int cipherbird_molecular_seal_with_key(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  molOpenKey: f('int cipherbird_molecular_open_with_key(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),

  /* Suite: one-call advanced combinations */
  suiteSealPq: f('int cipherbird_suite_seal_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealPqSntrup: f('int cipherbird_suite_seal_pq_sntrup(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenPq: f('int cipherbird_suite_open_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealSignedPq: f('int cipherbird_suite_seal_signed_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealSignedPqSntrup: f('int cipherbird_suite_seal_signed_pq_sntrup(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenSignedPq: f('int cipherbird_suite_open_signed_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealWithFile: f('int cipherbird_suite_seal_with_file(uint8_t*, size_t, const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenWithFile: f('int cipherbird_suite_open_with_file(uint8_t*, size_t, const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealKrDev: f('int cipherbird_suite_seal_with_keyring_device(uint8_t*, size_t, void*, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenKrDev: f('int cipherbird_suite_open_with_keyring_device(uint8_t*, size_t, void*, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealKrPw: f('int cipherbird_suite_seal_with_keyring_passphrase(uint8_t*, size_t, void*, const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenKrPw: f('int cipherbird_suite_open_with_keyring_passphrase(uint8_t*, size_t, void*, const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealKrPwZ: f('int cipherbird_suite_seal_with_keyring_passphrase(uint8_t*, size_t, void*, uint8_t*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenKrPwZ: f('int cipherbird_suite_open_with_keyring_passphrase(uint8_t*, size_t, void*, uint8_t*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteSealThr: f('int cipherbird_suite_seal_threshold(uint8_t*, size_t, uint8_t, uint8_t, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  /* Flagship/Fortress sealed messaging (tier 0=Flagship, 1=Fortress). */
  sealedGenRecip: f('int cipherbird_sealed_generate_recipient(int, _Out_ CryptoKeyPair*)'),
  sealedGenSender: f('int cipherbird_sealed_generate_sender(int, _Out_ CryptoKeyPair*)'),
  sealedSeal: f('int cipherbird_sealed_seal(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealedOpen: f('int cipherbird_sealed_open(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealedInspect: f('int cipherbird_sealed_inspect(uint8_t*, size_t, _Out_ CryptoSealedInfo*)'),
  sealedAddr: f('int cipherbird_sealed_addressed_to(uint8_t*, size_t, uint8_t*, size_t)'),
  sealedSealerBegin: f('int cipherbird_sealed_sealer_begin(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sealedSealerPreamble: f('int cipherbird_sealed_sealer_preamble(void *, _Out_ CryptoBuffer*)'),
  sealedSealerPush: f('int cipherbird_sealed_sealer_push(void *, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealedSealerFinalize: f('int cipherbird_sealed_sealer_finalize(void *, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  sealedSealerFree: f('void cipherbird_sealed_sealer_free(void *)'),
  sealedOpenerBegin: f('int cipherbird_sealed_opener_begin(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sealedOpenerPull: f('int cipherbird_sealed_opener_pull(void *, uint8_t*, size_t, _Out_ int*, _Out_ CryptoBuffer*)'),
  sealedOpenerFinalize: f('int cipherbird_sealed_opener_finalize(void *, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealedOpenerFree: f('void cipherbird_sealed_opener_free(void *)'),
  /* Session: PQ forward-secret ratchet (hybrid KEM Double Ratchet). */
  sessGenPrekey: f('int cipherbird_session_generate_prekey(_Out_ CryptoKeyPair*)'),
  sessInitiate: f('int cipherbird_session_initiate(uint8_t*, size_t, _Out_ void**)'),
  sessHandshake: f('int cipherbird_session_handshake(void *, _Out_ CryptoBuffer*)'),
  sessAccept: f('int cipherbird_session_accept(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sessEncrypt: f('int cipherbird_session_encrypt(void *, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sessDecrypt: f('int cipherbird_session_decrypt(void *, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sessFree: f('void cipherbird_session_free(void *)'),

  /* FROST(Ed25519, SHA-512): RFC 9591 threshold signatures. */
  frostKeygen: f('int cipherbird_frost_keygen(uint16_t, uint16_t, _Out_ CryptoFrostKeyGen*)'),
  frostKgFree: f('void cipherbird_frost_keygen_free(CryptoFrostKeyGen*)'),
  frostCommit: f('int cipherbird_frost_commit(uint8_t*, size_t, uint16_t, _Out_ CryptoFrostCommit*)'),
  frostCommitNonces: f('int cipherbird_frost_commit_with_nonces(uint16_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoFrostCommit*)'),
  frostCommitFree: f('void cipherbird_frost_commit_free(CryptoFrostCommit*)'),
  frostSign: f('int cipherbird_frost_sign(uint16_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint16_t*, uint8_t*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  frostAggregate: f('int cipherbird_frost_aggregate(uint8_t*, size_t, uint8_t*, size_t, uint16_t*, uint8_t*, uint8_t*, size_t, uint8_t*, _Out_ CryptoBuffer*)'),
  frostVerify: f('int cipherbird_frost_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  frostVerifyShare: f('int cipherbird_frost_verify_share(uint16_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint16_t*, uint8_t*, uint8_t*, size_t)'),

  /* HPKE (RFC 9180): DHKEM(X25519, HKDF-SHA256). */
  hpkeKeygen: f('int cipherbird_hpke_keygen(_Out_ CryptoKeyPair*)'),
  hpkeDerive: f('int cipherbird_hpke_derive_keypair(uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  hpkeSetupS: f('int cipherbird_hpke_setup_s(int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ void**)'),
  hpkeSetupR: f('int cipherbird_hpke_setup_r(int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  hpkeSeal: f('int cipherbird_hpke_seal(void*, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  hpkeOpen: f('int cipherbird_hpke_open(void*, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  hpkeExport: f('int cipherbird_hpke_export(void*, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  hpkeCtxFree: f('void cipherbird_hpke_context_free(void*)'),

  /* ECVRF (RFC 9381): verifiable random function. */
  ecvrfKeygen: f('int cipherbird_ecvrf_keygen(_Out_ CryptoKeyPair*)'),
  ecvrfPubkey: f('int cipherbird_ecvrf_public_key(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  ecvrfProve: f('int cipherbird_ecvrf_prove(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  ecvrfProofToHash: f('int cipherbird_ecvrf_proof_to_hash(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  ecvrfVerify: f('int cipherbird_ecvrf_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),

  /* OPRF (RFC 9497): oblivious pseudorandom function. */
  oprfDerive: f('int cipherbird_oprf_derive_keypair(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  oprfBlind: f('int cipherbird_oprf_blind(uint8_t*, size_t, _Out_ CryptoOprfBlind*)'),
  oprfBlindScalar: f('int cipherbird_oprf_blind_with_scalar(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoOprfBlind*)'),
  oprfBlindFree: f('void cipherbird_oprf_blind_free(CryptoOprfBlind*)'),
  oprfBlindEval: f('int cipherbird_oprf_blind_evaluate(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  oprfFinalize: f('int cipherbird_oprf_finalize(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  oprfEvaluate: f('int cipherbird_oprf_evaluate(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),

  /* OPAQUE aPAKE (OPAQUE-3DH, ristretto255-SHA-512). */
  opaqueRegRequest: f('int cipherbird_opaque_registration_request(uint8_t*, size_t, _Out_ CryptoOprfBlind*)'),
  opaqueRegResponse: f('int cipherbird_opaque_registration_response(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  opaqueFinalize: f('int cipherbird_opaque_finalize_request(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoOpaqueRecord*)'),
  opaqueRecordFree: f('void cipherbird_opaque_record_free(CryptoOpaqueRecord*)'),
  opaqueClientInit: f('int cipherbird_opaque_client_init(uint8_t*, size_t, _Out_ CryptoOpaqueKe1*)'),
  opaqueKe1Free: f('void cipherbird_opaque_ke1_free(CryptoOpaqueKe1*)'),
  opaqueServerRespond: f('int cipherbird_opaque_server_respond(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoOpaqueKe2*)'),
  opaqueKe2Free: f('void cipherbird_opaque_ke2_free(CryptoOpaqueKe2*)'),
  opaqueClientFinish: f('int cipherbird_opaque_client_finish(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoOpaqueKe3*)'),
  opaqueKe3Free: f('void cipherbird_opaque_ke3_free(CryptoOpaqueKe3*)'),
  opaqueServerFinish: f('int cipherbird_opaque_server_finish(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),

  /* BBS signatures + selective disclosure (BLS12-381-SHA-256). */
  bbsKeygen: f('int cipherbird_bbs_keygen(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  bbsSkToPk: f('int cipherbird_bbs_sk_to_pk(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsSign: f('int cipherbird_bbs_sign(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsVerify: f('int cipherbird_bbs_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t)'),
  bbsProofGen: f('int cipherbird_bbs_proof_gen(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsProofVerify: f('int cipherbird_bbs_proof_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t)'),
  /* BBS per-verifier pseudonyms + blind issuance (draft -per-verifier-linkability-02). */
  bbsCommitWithNym: f('int cipherbird_bbs_commit_with_nym(const uint8_t**, size_t*, size_t, const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  bbsBlindSignWithNym: f('int cipherbird_bbs_blind_sign_with_nym(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint8_t*, size_t, uint64_t, _Out_ CryptoBuffer*)'),
  bbsFinalizeNymSecrets: f('int cipherbird_bbs_finalize_nym_secrets(const uint8_t**, size_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsCalculatePseudonym: f('int cipherbird_bbs_calculate_pseudonym(uint8_t*, size_t, const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsProofGenWithPseudonym: f('int cipherbird_bbs_proof_gen_with_pseudonym(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, const uint8_t**, size_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t, uint64_t*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  bbsProofVerifyWithPseudonym: f('int cipherbird_bbs_proof_verify_with_pseudonym(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint64_t, uint64_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t)'),
  /* Standalone blind issuance (draft-irtf-cfrg-bbs-blind-signatures-02, no pseudonyms). */
  bbsBlindCommit: f('int cipherbird_bbs_blind_commit(const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  bbsBlindSign: f('int cipherbird_bbs_blind_sign(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsVerifyBlindSign: f('int cipherbird_bbs_verify_blind_sign(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, const uint8_t**, size_t*, size_t, uint8_t*, size_t)'),
  bbsHashToScalar: f('int cipherbird_bbs_hash_to_scalar(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  /* Incremental BLAKE3 + Noise XX. */
  b3Create: f('int cipherbird_blake3_hasher_create(uint8_t*, size_t, _Out_ void**)'),
  b3Update: f('int cipherbird_blake3_hasher_update(void*, uint8_t*, size_t)'),
  b3Finalize: f('int cipherbird_blake3_hasher_finalize(void*, size_t, _Out_ CryptoBuffer*)'),
  b3Free: f('void cipherbird_blake3_hasher_free(void*)'),
  noiseCreate: f('int cipherbird_noise_create(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  noiseWrite: f('int cipherbird_noise_write_message(void*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  noiseRead: f('int cipherbird_noise_read_message(void*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  noiseFinished: f('int cipherbird_noise_handshake_finished(void*)'),
  noiseHash: f('int cipherbird_noise_handshake_hash(void*, _Out_ CryptoBuffer*)'),
  noiseRemote: f('int cipherbird_noise_remote_static(void*, _Out_ CryptoBuffer*)'),
  noiseSplit: f('int cipherbird_noise_split(void*)'),
  noiseEnc: f('int cipherbird_noise_encrypt(void*, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  noiseDec: f('int cipherbird_noise_decrypt(void*, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  noiseDecAt: f('int cipherbird_noise_decrypt_at(void*, uint64_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  noiseFree: f('void cipherbird_noise_free(void*)'),
  /* Stateful RNGs, advanced steganography, composed carriers and FEC. */
  drbgInstantiate: f('int cipherbird_drbg_instantiate(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  drbgGenerate: f('int cipherbird_drbg_generate(void*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  drbgReseed: f('int cipherbird_drbg_reseed(void*, uint8_t*, size_t, uint8_t*, size_t)'),
  drbgFree: f('void cipherbird_drbg_free(void*)'),
  fortunaNew: f('int cipherbird_fortuna_new(_Out_ void**)'),
  fortunaAdd: f('int cipherbird_fortuna_add_entropy(void*, uint8_t, uint8_t*, size_t)'),
  fortunaGen: f('int cipherbird_fortuna_generate(void*, size_t, _Out_ CryptoBuffer*)'),
  fortunaReseed: f('int cipherbird_fortuna_reseed(void*)'),
  fortunaCount: f('uint64_t cipherbird_fortuna_reseed_count(void*)'),
  fortunaFree: f('void cipherbird_fortuna_free(void*)'),
  stegoEmbedKeyed: f('int cipherbird_stego_embed_keyed(const char*, uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  stegoExtractKeyed: f('int cipherbird_stego_extract_keyed(const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoEmbedEncrypted: f('int cipherbird_stego_embed_encrypted(const char*, uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  stegoExtractDecrypt: f('int cipherbird_stego_extract_decrypt(const char*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoInspect: f('int cipherbird_stego_inspect(const char*, _Out_ CryptoFileInspection*)'),
  stegoDetectHidden: f('int cipherbird_stego_detect_hidden(const char*, _Out_ CryptoHiddenDataReport*)'),
  stegoContentDigest: f('int cipherbird_stego_content_digest(const char*, _Out_ CryptoBuffer*)'),
  stegoEmbedBytes: f('int cipherbird_stego_embed_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoExtractBytes: f('int cipherbird_stego_extract_bytes(uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  stegoCapacityBytes: f('int cipherbird_stego_capacity_bytes(uint8_t*, size_t, uint8_t, _Out_ size_t*)'),
  stegoEmbedKeyedBytes: f('int cipherbird_stego_embed_keyed_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoExtractKeyedBytes: f('int cipherbird_stego_extract_keyed_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoEmbedEncryptedBytes: f('int cipherbird_stego_embed_encrypted_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoExtractDecryptBytes: f('int cipherbird_stego_extract_decrypt_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoInspectBytes: f('int cipherbird_stego_inspect_bytes(uint8_t*, size_t, uint8_t, _Out_ CryptoFileInspection*)'),
  stegoContentDigestBytes: f('int cipherbird_stego_content_digest_bytes(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  stegoDetectHiddenBytes: f('int cipherbird_stego_detect_hidden_bytes(uint8_t*, size_t, uint8_t, _Out_ CryptoHiddenDataReport*)'),
  entFromBytes: f('int cipherbird_entropy_from_bytes(uint8_t*, size_t, int, double, int, _Out_ void**)'),
  assessHealthBytes: f('int cipherbird_entropy_assess_health_bytes(uint8_t*, size_t, size_t, double, _Out_ CryptoHealthReport2*)'),
  keyFromBytes: f('int cipherbird_key_from_bytes(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealWithBytes: f('int cipherbird_seal_with_bytes(uint8_t*, size_t, const char*, const char*, _Out_ CryptoPacket*)'),
  openWithBytes: f('int cipherbird_open_with_bytes(uint8_t*, size_t, CryptoPacket*, const char*, _Out_ CryptoBuffer*)'),
  suiteSealWithMedia: f('int cipherbird_suite_seal_with_media(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteOpenWithMedia: f('int cipherbird_suite_open_with_media(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  physicalSealBytes: f('int cipherbird_physical_seal_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  physicalOpenBytes: f('int cipherbird_physical_open_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  imageFactorSealBytes: f('int cipherbird_image_factor_seal_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  imageFactorOpenBytes: f('int cipherbird_image_factor_open_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  hpkeStegoSealBytes: f('int cipherbird_hpke_stego_seal_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  hpkeStegoOpenBytes: f('int cipherbird_hpke_stego_open_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  assessFileHealth: f('int cipherbird_entropy_assess_file_health(const char*, size_t, _Out_ CryptoHealthReport*)'),
  fecEncode: f('int cipherbird_fec_encode(uint8_t*, size_t, int, _Out_ CryptoBuffer*)'),
  fecDecode: f('int cipherbird_fec_decode(uint8_t*, size_t, int, size_t, _Out_ CryptoBuffer*)'),
  physicalSeal: f('int cipherbird_physical_seal(const char*, uint8_t*, size_t, uint8_t*, size_t, const char*, const char*)'),
  physicalOpen: f('int cipherbird_physical_open(const char*, uint8_t*, size_t, const char*, _Out_ CryptoBuffer*)'),
  imageFactorSeal: f('int cipherbird_image_factor_seal(uint8_t*, size_t, const char*, uint8_t*, size_t, uint8_t*, size_t, const char*, const char*)'),
  imageFactorOpen: f('int cipherbird_image_factor_open(uint8_t*, size_t, const char*, uint8_t*, size_t, const char*, _Out_ CryptoBuffer*)'),
  hpkeStegoSeal: f('int cipherbird_hpke_stego_seal(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const char*, const char*, _Out_ CryptoBuffer*)'),
  hpkeStegoOpen: f('int cipherbird_hpke_stego_open(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const char*, _Out_ CryptoBuffer*)'),
  bbsRandomScalar: f('int cipherbird_bbs_random_scalar(_Out_ CryptoBuffer*)'),
  suiteOpenThr: f('int cipherbird_suite_open_threshold(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suiteEvmAddr: f('int cipherbird_suite_evm_address(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  /* Media entropy with an explicit policy and the calibrated health report. */
  entFromFilePolicy: f('int cipherbird_entropy_from_file_with_policy(const char*, int, double, int, _Out_ void**)'),
  assessFileHealth2: f('int cipherbird_entropy_assess_file_health_v2(const char*, size_t, double, _Out_ CryptoHealthReport2*)'),
  /* Live entropy: a continuous source fed by a stream. */
  liveNew: f('int cipherbird_live_entropy_new(double, int, double, _Out_ void**)'),
  liveFeed: f('int cipherbird_live_entropy_feed(void*, uint8_t*, size_t, uint8_t, _Out_ CryptoLiveFeedReport*)'),
  liveGenerate: f('int cipherbird_live_entropy_generate(void*, size_t, _Out_ CryptoBuffer*)'),
  liveStatus: f('int cipherbird_live_entropy_status(void*, _Out_ CryptoLiveStatus*)'),
  liveFree: f('void cipherbird_live_entropy_free(void*)'),
  /* Keyring hardware slots (a platform key module wraps the factor). */
  krAddHw: f('int cipherbird_keyring_add_hardware_slot(void*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  krSetHwBlob: f('int cipherbird_keyring_set_hardware_blob(void*, size_t, uint8_t*, size_t)'),
  krSlotType: f('int cipherbird_keyring_slot_type(void*, size_t, _Out_ int*)'),
  krHwSlot: f('int cipherbird_keyring_hardware_slot(void*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  krUnlockHw: f('int cipherbird_keyring_unlock_with_hardware(void*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  /* X-Wing (ML-KEM-768 + X25519). */
  xwKeygen: f('int cipherbird_xwing_keygen(_Out_ CryptoKeyPair*)'),
  xwFromSeed: f('int cipherbird_xwing_keypair_from_seed(uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  xwEncaps: f('int cipherbird_xwing_encapsulate(uint8_t*, size_t, _Out_ CryptoKemEncapsResult*)'),
  xwDecaps: f('int cipherbird_xwing_decapsulate(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  /* HPKE with a selectable KEM. */
  hpkeKemAvail: f('int cipherbird_hpke_kem_available(int)'),
  hpkeKeygenKem: f('int cipherbird_hpke_keygen_kem(int, _Out_ CryptoKeyPair*)'),
  hpkeDeriveKem: f('int cipherbird_hpke_derive_keypair_kem(int, uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  hpkeSetupSKem: f('int cipherbird_hpke_setup_s_kem(int, int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ void**)'),
  hpkeSetupRKem: f('int cipherbird_hpke_setup_r_kem(int, int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  /* Suite v2 signed sealed envelopes. */
  suite2Seal: f('int cipherbird_suite2_seal(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, int, _Out_ CryptoBuffer*)'),
  suite2Open: f('int cipherbird_suite2_open(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  suite2SuiteOf: f('int cipherbird_suite2_suite_of(uint8_t*, size_t, _Out_ int*)'),
  /* Session v2: the X-Wing ratchet behind an authenticated handshake. */
  sess2GenPrekey: f('int cipherbird_session2_generate_prekey(uint8_t*, size_t, _Out_ CryptoKeyPair*)'),
  sess2VerifyPrekey: f('int cipherbird_session2_verify_prekey(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sess2Initiate: f('int cipherbird_session2_initiate(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sess2Handshake: f('int cipherbird_session2_handshake(void *, _Out_ CryptoBuffer*)'),
  sess2Claimed: f('int cipherbird_session2_claimed_initiator(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sess2Accept: f('int cipherbird_session2_accept(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sess2Encrypt: f('int cipherbird_session2_encrypt(void *, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sess2Decrypt: f('int cipherbird_session2_decrypt(void *, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sess2Free: f('void cipherbird_session2_free(void *)'),
  /* FIPS profile (OpenSSL FIPS Provider); every call fails outside that profile. */
  fipsAvailable: f('int cipherbird_fips_available()'),
  fipsInit: f('int cipherbird_fips_init(const char*, const char*)'),
  fipsStatus: f('int cipherbird_fips_status(_Out_ CryptoFipsStatus*)'),
  fipsStatusFree: f('void cipherbird_fips_status_free(CryptoFipsStatus*)'),
  fipsDigest: f('int cipherbird_fips_digest(int, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsHmac: f('int cipherbird_fips_hmac(int, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsHmacVerify: f('int cipherbird_fips_hmac_verify(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsHkdf: f('int cipherbird_fips_hkdf(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  fipsPbkdf2: f('int cipherbird_fips_pbkdf2(int, uint8_t*, size_t, uint8_t*, size_t, uint32_t, size_t, _Out_ CryptoBuffer*)'),
  fipsRandom: f('int cipherbird_fips_random(size_t, _Out_ CryptoBuffer*)'),
  fipsAesGcmEnc: f('int cipherbird_fips_aes_gcm_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsAesGcmDec: f('int cipherbird_fips_aes_gcm_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsP256Keygen: f('int cipherbird_fips_p256_keygen(_Out_ CryptoKeyPair*)'),
  fipsP256Ecdh: f('int cipherbird_fips_p256_ecdh(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsP256Sign: f('int cipherbird_fips_p256_sign(uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsP256Verify: f('int cipherbird_fips_p256_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsP256Pub: f('int cipherbird_fips_p256_public_key(uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsEnvCreate: f('int cipherbird_fips_envelope_create(_Out_ void**)'),
  fipsEnvDeser: f('int cipherbird_fips_envelope_deserialise(uint8_t*, size_t, _Out_ void**)'),
  fipsEnvAddPw: f('int cipherbird_fips_envelope_add_passphrase_slot(void*, uint8_t*, size_t, uint32_t)'),
  fipsEnvAddKey: f('int cipherbird_fips_envelope_add_key_slot(void*, uint8_t*, size_t)'),
  fipsEnvUnlockPw: f('int cipherbird_fips_envelope_unlock_with_passphrase(void*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsEnvUnlockKey: f('int cipherbird_fips_envelope_unlock_with_key(void*, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsEnvRemove: f('int cipherbird_fips_envelope_remove_slot(void*, size_t)'),
  fipsEnvCount: f('size_t cipherbird_fips_envelope_slot_count(void*)'),
  fipsEnvSer: f('int cipherbird_fips_envelope_serialise(void*, _Out_ CryptoBuffer*)'),
  fipsEnvFree: f('void cipherbird_fips_envelope_free(void*)'),
  fipsHpkeSeal: f('int cipherbird_fips_hpke_p256_seal(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  fipsHpkeOpen: f('int cipherbird_fips_hpke_p256_open(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  /* Keyed BLAKE2b with a chosen output length, allocating and into a caller buffer. */
  blake2bKeyed: f('int cipherbird_blake2b_keyed(uint8_t*, size_t, uint8_t*, size_t, size_t, _Out_ CryptoBuffer*)'),
  blake2bKeyedInto: f('int cipherbird_blake2b_keyed_into(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  /* PASETO v4.local and the cb1 tokens: one call each, into caller buffers. */
  pasetoEncLen: f('size_t cipherbird_paseto_v4_local_encrypt_len(size_t, size_t)'),
  pasetoDecCap: f('size_t cipherbird_paseto_v4_local_decrypt_cap(size_t)'),
  pasetoEnc: f('int cipherbird_paseto_v4_local_encrypt(uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  pasetoDec: f('int cipherbird_paseto_v4_local_decrypt(uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  cb1LocalEncLen: f('size_t cipherbird_cb1_local_encrypt_len(size_t, size_t)'),
  cb1LocalDecCap: f('size_t cipherbird_cb1_local_decrypt_cap(size_t)'),
  cb1LocalEnc: f('int cipherbird_cb1_local_encrypt(uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  cb1LocalDec: f('int cipherbird_cb1_local_decrypt(uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  cb1PubSignLen: f('size_t cipherbird_cb1_public_sign_len(size_t, size_t)'),
  cb1PubVerifyCap: f('size_t cipherbird_cb1_public_verify_cap(size_t)'),
  cb1PubSign: f('int cipherbird_cb1_public_sign(uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  cb1PubVerify: f('int cipherbird_cb1_public_verify(uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  /* The generic token API: every format by name (docs/TOKEN_API.md). */
  tokenFormats: f('int cipherbird_token_formats(uint8_t*, size_t, _Out_ size_t*)'),
  tokenIssueLen: f('int cipherbird_token_issue_len(const char*, size_t, size_t, _Out_ size_t*)'),
  tokenAcceptCap: f('int cipherbird_token_accept_cap(const char*, size_t, _Out_ size_t*)'),
  tokenKeygen: f('int cipherbird_token_keygen(const char*, uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, _Out_ size_t*)'),
  tokenIssue: f('int cipherbird_token_issue(const char*, uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  tokenAccept: f('int cipherbird_token_accept(const char*, uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  tokenPeekFormat: f('int cipherbird_token_peek_format(uint8_t*, size_t, uint8_t*, size_t, _Out_ size_t*)'),
  zstd: f('int cipherbird_zstd_decompress(uint8_t*, size_t, size_t, uint32_t, _Out_ CryptoBuffer*)'),
  tokenPeekFooter: f('int cipherbird_token_peek_footer(uint8_t*, size_t, uint8_t*, size_t, _Out_ size_t*)'),
  };
  _native = native;
  return _native;
}

/*
 * Proxy so existing `fn.xxx` call sites stay unchanged but trigger the lazy load
 * on first property access.
 */
const fn = new Proxy({}, { get: (_t, prop) => ensureLoaded()[prop] });

/* Helpers */
/* koffi.decode already returns a fresh Uint8Array that owns its memory, so
 * the Buffer wraps it rather than copying it again. */
function decodeBytes(ptr, len) {
  const u = koffi.decode(ptr, 'uint8_t', len);
  return Buffer.from(u.buffer, u.byteOffset, u.byteLength);
}
const b = (cb) => (!cb.data || Number(cb.len) === 0) ? Buffer.alloc(0)
  : decodeBytes(cb.data, Number(cb.len));

/*
 * Statuses (C ABI v4). Every fallible call returns a CIPHERBIRD_* status and
 * writes its result through a trailing out-parameter. The message of a
 * failure is thread-local in the engine, so failure() must run on the thread
 * that made the call and before any other engine call: every helper below
 * reads it immediately after the call it checks. The async worker runs a
 * whole method, call and read together, inside one job on its own thread.
 */
function failure(status) {
  const message = fn.lastError();
  const name = fn.statusName(status);
  return new CipherBirdError(status, message, name);
}
function check(status) { if (status !== Status.ok) throw failure(status); }
/* A check that answered a boolean before ABI v4: a failed check, a bad argument or malformed input is false; anything else throws. */
function verdict(status) {
  if (status === Status.ok) return true;
  if (status === Status.verify || status === Status.argument || status === Status.format) return false;
  throw failure(status);
}
/* A CryptoBuffer out-parameter, freed (wiped) once copied. */
function takeBuf(o) { const out = b(o); fn.bufFree(o); return out; }
/* Call f(...args, &CryptoBuffer) and return the bytes. */
function ob(f, ...args) { const o = {}; check(f(...args, o)); return takeBuf(o); }
/* Call f(...args, &T) for an output struct; the caller frees it. */
function ostruct(f, ...args) { const o = {}; check(f(...args, o)); return o; }
/* Call f(...args, &handle) and return the handle. */
function oh(f, ...args) { const o = [null]; check(f(...args, o)); return o[0]; }
function kp(k) { const pub = b(k.public_key), sec = b(k.secret_key); fn.kpFree(k); return { publicKey: pub, secretKey: sec }; }
/* Call f(...args, &CryptoKeyPair) and return { publicKey, secretKey }. */
function okp(f, ...args) { return kp(ostruct(f, ...args)); }
/* A count or selector written through an out-parameter. A bad argument or malformed input answers `fallback`, the value v3 returned for it; other failures throw. */
function outCount(fallback, f, ...args) {
  const o = [0];
  const s = f(...args, o);
  if (s === Status.ok) return Number(o[0]);
  if (s === Status.argument || s === Status.format) return fallback;
  throw failure(s);
}
/* A NUL-terminated string an output struct owns; the struct's free releases it. */
const strOf = (p) => (p ? koffi.decode(p, 'char', -1) : '');
function requiredKp(pair, what) {
  if (pair.publicKey.length === 0 || pair.secretKey.length === 0) throw new Error(`cipherbird: ${what} key derivation is not available in this engine`);
  return pair;
}
function seedOfLength(seed, check, what) {
  const bytes = u8(seed);
  if (!check(bytes.length)) throw new RangeError(`cipherbird: ${what}, got ${bytes.length} bytes`);
  return bytes;
}
const u8 = (x) => Buffer.isBuffer(x) ? x : Buffer.from(x);

/** Overwrites a Buffer or typed array with zeros. Call it on key material you are done with. */
function wipe(bytes) { if (bytes && typeof bytes.fill === 'function') bytes.fill(0); return bytes; }

/*
 * Runs `use` with a NUL-terminated copy of a password (string or bytes) and
 * wipes the copy afterwards. koffi hands a Buffer to the engine by pointer,
 * so no further copy is made; a string password is marshalled by koffi into
 * memory nothing can wipe, which is why every password path goes through here.
 */
function withPassword(pw, use) {
  const z = Buffer.isBuffer(pw) || ArrayBuffer.isView(pw)
    ? Buffer.concat([Buffer.from(pw.buffer, pw.byteOffset, pw.byteLength), Buffer.alloc(1)])
    : Buffer.from(String(pw) + '\0', 'utf8');
  try { return use(z); } finally { z.fill(0); }
}

/**
 * Secret material with a definite end of life: wipe() overwrites the bytes
 * with zeros and every later access throws, so a key copy cannot linger on
 * the heap unnoticed.
 */
class Secret {
  constructor(bytes) { this._b = u8(bytes); this._wiped = false; }
  /** Takes ownership of `bytes` without copying. */
  static take(bytes) { return new Secret(bytes); }
  /** A private copy; the caller still owns the original. */
  static copy(bytes) { return new Secret(Buffer.from(u8(bytes))); }
  get bytes() { if (this._wiped) throw new Error('cipherbird: this secret was wiped'); return this._b; }
  get length() { return this._b.length; }
  get wiped() { return this._wiped; }
  wipe() { if (this._wiped) return; this._wiped = true; this._b.fill(0); }
}
/* Parse [index(1)|ylen(4 LE)|y] records into individual distributable share records. */
function splitShareRecords(blob) {
  const out = [];
  for (let off = 0; off + 5 <= blob.length;) {
    const yl = blob.readUInt32LE(off + 1);
    const end = off + 5 + yl;
    if (end > blob.length) break;
    out.push(blob.subarray(off, end));
    off = end;
  }
  return out;
}

/* CryptoAsymBundle <-> JS { boxPublic, boxSecret, signPublic, signSecret }. */
function bundle(bd) {
  const out = { boxPublic: b(bd.box_public), boxSecret: b(bd.box_secret), signPublic: b(bd.sign_public), signSecret: b(bd.sign_secret) };
  fn.bundleFree(bd); return out;
}
function bundleToC(x) {
  return { box_public: { data: u8(x.boxPublic), len: x.boxPublic.length }, box_secret: { data: u8(x.boxSecret), len: x.boxSecret.length }, sign_public: { data: u8(x.signPublic), len: x.signPublic.length }, sign_secret: { data: u8(x.signSecret), len: x.signSecret.length } };
}
/* CryptoDerivedKeys -> JS { symmetricKey, ... , rawEntropy }. */
function derived(dk) {
  const out = { symmetricKey: b(dk.symmetric_key), vaultMasterKey: b(dk.vault_master_key), signingSeed: b(dk.signing_seed), boxSeed: b(dk.box_seed), streamKey: b(dk.stream_key), rawEntropy: b(dk.raw_entropy) };
  fn.derivedFree(dk); return out;
}
/* CryptoPacket <-> JS { ciphertext, signature, kdfSalt }. */
function pktFrom(p) { const out = { ciphertext: b(p.ciphertext), signature: b(p.signature), kdfSalt: b(p.kdf_salt) }; fn.pktFree(p); return out; }
function pktTo(p) { return { ciphertext: { data: u8(p.ciphertext), len: p.ciphertext.length }, signature: { data: u8(p.signature), len: p.signature.length }, kdf_salt: { data: u8(p.kdfSalt), len: p.kdfSalt.length } }; }

/*
 * Internal: synchronously load + initialize the native lib. Used by the worker
 * in preload() and reachable from the main thread for the lazy fallback.
 */
function _warm() {
  const a = ensureLoaded();
  check(a.init());
  a.version();
  return true;
}

/*
 * Optionally warm the native binding OFF the main thread.
 *
 * Spawns a short-lived worker_thread that loads the shared library and runs the
 * one-time libsodium init. dlopen mapping and libsodium init are process-global,
 * so this warms the path for the main thread's later lazy load: the first
 * synchronous crypto call then pays no load cost. Returns a Promise<boolean>
 * you may ignore (fire-and-forget) or await; the crypto API never requires
 * awaiting it. Falls back to a same-thread warm if workers are unavailable.
 */
function preload() {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    let Worker;
    try { ({ Worker } = require('node:worker_threads')); }
    catch { try { _warm(); } catch { /* ignore */ } return done(true); }
    try {
      const code = `
        const { workerData, parentPort } = require('node:worker_threads');
        try { require(workerData.modulePath)._warm(); parentPort.postMessage({ ok: true }); }
        catch (e) { parentPort.postMessage({ ok: false, error: String(e) }); }`;
      const w = new Worker(code, { eval: true, workerData: { modulePath: __filename } });
      w.once('message', (m) => { w.terminate(); done(!!(m && m.ok)); });
      w.once('error', () => done(false));
      w.once('exit', (c) => done(c === 0));
    } catch { done(false); }
  });
}

/*
 * Public API
 * Flagship / Fortress: state-of-the-art sealed messaging
 * Two assurance tiers of one construction (encapsulate -> sign-then-encrypt inside
 * a key-committing cascade, recipient-bound, auth-first). A self-contained,
 * drop-in messaging layer.
 */
const SealedTier = Object.freeze({ Flagship: 0, Fortress: 1 });
/**
 * The kdf presets of vaultCreate and keyring passphrase slots. Argon2id makes
 * every guess at the master key cost an attacker the memory and time it costs
 * you on each seal and open: Interactive is 64 MiB (about 0.07 s on an Apple
 * M3 Max), Sensitive 1 GiB (about 1.8 s). WithoutArgon2 uses keyed BLAKE2b,
 * under a microsecond, and is only for a master key that is already a random
 * key of at least 32 bytes; passphrase slots refuse it.
 */
const KdfPreset = Object.freeze({ Interactive: 0, Sensitive: 1, WithoutArgon2: 2 });

const _optA = (o) => (o && o.aad ? u8(o.aad) : null);
const _optAL = (o) => (o && o.aad ? u8(o.aad).length : 0);
const _optP = (o) => (o && o.purpose ? u8(o.purpose) : null);
const _optPL = (o) => (o && o.purpose ? u8(o.purpose).length : 0);

/*
 * StreamSealer: encrypt a stream: preamble() once, push() each chunk,
 * finalize() for the last chunk + signed trailer; close() when done.
 */
class SealedStreamSealer {
  constructor(handle) { this._h = handle; }
  preamble() { return ob(fn.sealedSealerPreamble, this._h); }
  push(chunk) { return ob(fn.sealedSealerPush, this._h, u8(chunk), u8(chunk).length); }
  finalize(last = null) {
    const outTrailer = {};
    const ciphertext = ob(fn.sealedSealerFinalize, this._h, last ? u8(last) : null, last ? u8(last).length : 0, outTrailer);
    return { ciphertext, trailer: takeBuf(outTrailer) };
  }
  close() { if (this._h) { fn.sealedSealerFree(this._h); this._h = null; } }
}

/*
 * StreamOpener: decrypt a stream: pull() each chunk ({plaintext, final}), then
 * finalize(trailer) to verify the sender signature over the whole stream.
 */
class SealedStreamOpener {
  constructor(handle) { this._h = handle; }
  pull(ct) {
    const outFinal = [0];
    const plaintext = ob(fn.sealedOpenerPull, this._h, u8(ct), u8(ct).length, outFinal);
    return { plaintext, final: outFinal[0] === 1 };
  }
  finalize(trailer) { ob(fn.sealedOpenerFinalize, this._h, u8(trailer), u8(trailer).length); return true; }
  close() { if (this._h) { fn.sealedOpenerFree(this._h); this._h = null; } }
}

/*
 * Identity: the config/setup handle. Bundles a party's recipient (KEM) keypair
 * for receiving and sender (signature) keypair for signing. Publish the publics,
 * keep the secrets.
 */
class Identity {
  constructor(tier, recipientPublic, recipientSecret, senderPublic, senderSecret) {
    this.tier = tier;
    this.recipientPublic = recipientPublic; this.recipientSecret = recipientSecret;
    this.senderPublic = senderPublic; this.senderSecret = senderSecret;
  }
  static generate(tier = SealedTier.Flagship) {
    const r = okp(fn.sealedGenRecip, tier);
    const s = okp(fn.sealedGenSender, tier);
    return new Identity(tier, r.publicKey, r.secretKey, s.publicKey, s.secretKey);
  }
  seal(plaintext, recipientPublic, opts = null) {
    return ob(fn.sealedSeal, this.tier, u8(plaintext), u8(plaintext).length,
      u8(recipientPublic), u8(recipientPublic).length, u8(this.senderSecret), u8(this.senderSecret).length,
      _optA(opts), _optAL(opts), _optP(opts), _optPL(opts));
  }
  open(envelope, senderPublic, opts = null) {
    return ob(fn.sealedOpen, this.tier, u8(envelope), u8(envelope).length,
      u8(this.recipientSecret), u8(this.recipientSecret).length,
      u8(this.recipientPublic), u8(this.recipientPublic).length,
      u8(senderPublic), u8(senderPublic).length,
      _optA(opts), _optAL(opts), _optP(opts), _optPL(opts));
  }
  newStreamSealer(recipientPublic, opts = null) {
    const h = oh(fn.sealedSealerBegin, this.tier, u8(recipientPublic), u8(recipientPublic).length,
      u8(this.senderSecret), u8(this.senderSecret).length, _optP(opts), _optPL(opts));
    return new SealedStreamSealer(h);
  }
  newStreamOpener(preamble, senderPublic, opts = null) {
    const h = oh(fn.sealedOpenerBegin, this.tier, u8(preamble), u8(preamble).length,
      u8(this.recipientSecret), u8(this.recipientSecret).length,
      u8(this.recipientPublic), u8(this.recipientPublic).length,
      u8(senderPublic), u8(senderPublic).length, _optP(opts), _optPL(opts));
    return new SealedStreamOpener(h);
  }
}

/*
 * Session: PQ forward-secret ratchet (hybrid KEM Double Ratchet)
 * A live channel with forward secrecy + post-compromise security, all PQ.
 */
class Session {
  constructor(handle) { this._h = handle; }

  /** Responder: generate a prekey (hybrid-KEM keypair). Publish publicKey. */
  static generatePrekey() { return okp(fn.sessGenPrekey); }

  /** Initiator: start a session to the responder's prekey public key. */
  static initiate(responderPrekeyPublic) {
    const h = oh(fn.sessInitiate, u8(responderPrekeyPublic), u8(responderPrekeyPublic).length);
    return new Session(h);
  }

  /** The handshake message to send to the responder (Session.accept). */
  handshake() { return ob(fn.sessHandshake, this._h); }

  /** Responder: accept a handshake with your prekey (public + secret). */
  static accept(handshake, prekeyPublic, prekeySecret) {
    const h = oh(fn.sessAccept, u8(handshake), u8(handshake).length,
      u8(prekeyPublic), u8(prekeyPublic).length, u8(prekeySecret), u8(prekeySecret).length);
    return new Session(h);
  }

  encrypt(plaintext, aad = null) {
    return ob(fn.sessEncrypt, this._h, u8(plaintext), u8(plaintext).length,
      aad ? u8(aad) : null, aad ? u8(aad).length : 0);
  }
  decrypt(message, aad = null) {
    return ob(fn.sessDecrypt, this._h, u8(message), u8(message).length,
      aad ? u8(aad) : null, aad ? u8(aad).length : 0);
  }
  close() { if (this._h) { fn.sessFree(this._h); this._h = null; } }
}

/*
 * FROST(Ed25519, SHA-512): t-of-n threshold signatures (RFC 9591)
 * t of n parties jointly produce ONE ordinary Ed25519 signature; no single party
 * can sign, any t can, and the result verifies with plain Ed25519 against the
 * group public key. Commitments/nonces are plain {hiding, binding} byte objects.
 *
 * const kg = Frost.keygen(5, 3);                 any 3-of-5 sign
 * const r0 = Frost.commit(kg.secretShares[0], 1);
 * const r1 = Frost.commit(kg.secretShares[1], 2);
 * const r3 = Frost.commit(kg.secretShares[3], 4);
 * const cs = [r0.commitment, r1.commitment, r3.commitment];
 * const s0 = Frost.sign(1, kg.secretShares[0], kg.groupPublicKey, r0.nonces, msg, cs);
 * const s1 = Frost.sign(2, kg.secretShares[1], kg.groupPublicKey, r1.nonces, msg, cs);
 * const s3 = Frost.sign(4, kg.secretShares[3], kg.groupPublicKey, r3.nonces, msg, cs);
 * const sig = Frost.aggregate(kg.groupPublicKey, msg, cs, [s0, s1, s3]);
 * Frost.verify(msg, sig, kg.groupPublicKey);     true (standard Ed25519)
 */
function frostCommitOut(c, identifier) {
  const nonces = { hiding: b(c.hiding_nonce), binding: b(c.binding_nonce) };
  const commitment = { identifier, hiding: b(c.hiding_commit), binding: b(c.binding_commit) };
  fn.frostCommitFree(c);
  return { nonces, commitment };
}
/* Flatten commitments into the three parallel wire arrays. */
function frostBufs(cs) {
  return {
    ids: cs.map((c) => c.identifier),
    hid: Buffer.concat(cs.map((c) => u8(c.hiding))),
    bnd: Buffer.concat(cs.map((c) => u8(c.binding))),
  };
}
const Frost = {
  /** Trusted-dealer split: any t of n shares can sign. Share i has identifier i+1. */
  keygen(n, t) {
    const kg = ostruct(fn.frostKeygen, n, t);
    const count = Number(kg.count);
    const groupPublicKey = b(kg.group_public_key);
    const secs = b(kg.secret_shares), pubs = b(kg.public_shares);
    fn.frostKgFree(kg);
    const secretShares = [], publicShares = [];
    for (let i = 0; i < count; i++) {
      secretShares.push(secs.subarray(i * 32, i * 32 + 32));
      publicShares.push(pubs.subarray(i * 32, i * 32 + 32));
    }
    return { groupPublicKey, secretShares, publicShares };
  },
  /** Round 1: fresh random {nonces, commitment} for a share. Keep nonces secret. */
  commit(shareSecret, identifier) {
    return frostCommitOut(ostruct(fn.frostCommit, u8(shareSecret), u8(shareSecret).length, identifier), identifier);
  },
  /** Deterministic round-1 commit from caller nonces (test vectors). */
  commitWithNonces(identifier, hiding, binding) {
    return frostCommitOut(ostruct(fn.frostCommitNonces, identifier, u8(hiding), u8(hiding).length, u8(binding), u8(binding).length), identifier);
  },
  /** Round 2: this participant's 32-byte signature share. */
  sign(identifier, shareSecret, groupPublicKey, nonces, msg, commitments) {
    const { ids, hid, bnd } = frostBufs(commitments);
    return ob(fn.frostSign, identifier, u8(shareSecret), u8(shareSecret).length,
      u8(groupPublicKey), u8(groupPublicKey).length,
      u8(nonces.hiding), u8(nonces.hiding).length,
      u8(nonces.binding), u8(nonces.binding).length,
      u8(msg), u8(msg).length, ids, hid, bnd, commitments.length);
  },
  /** Aggregate shares -> one 64-byte Ed25519 signature. */
  aggregate(groupPublicKey, msg, commitments, sigShares) {
    const { ids, hid, bnd } = frostBufs(commitments);
    const flat = Buffer.concat(sigShares.map(u8));
    return ob(fn.frostAggregate, u8(groupPublicKey), u8(groupPublicKey).length,
      u8(msg), u8(msg).length, ids, hid, bnd, commitments.length, flat);
  },
  /** Verify an aggregate signature (standard Ed25519). */
  verify(msg, sig, groupPublicKey) {
    return verdict(fn.frostVerify(u8(msg), u8(msg).length, u8(sig), u8(sig).length, u8(groupPublicKey), u8(groupPublicKey).length));
  },
  /** Verify one participant's signature share against its public share. */
  verifyShare(identifier, publicShare, sigShare, commitment, groupPublicKey, msg, commitments) {
    const { ids, hid, bnd } = frostBufs(commitments);
    return verdict(fn.frostVerifyShare(identifier, u8(publicShare), u8(publicShare).length,
      u8(sigShare), u8(sigShare).length,
      u8(commitment.hiding), u8(commitment.hiding).length,
      u8(commitment.binding), u8(commitment.binding).length,
      u8(groupPublicKey), u8(groupPublicKey).length,
      u8(msg), u8(msg).length, ids, hid, bnd, commitments.length));
  },
};

/*
 * HPKE: Hybrid Public Key Encryption (RFC 9180)
 * The wire-standard hybrid PKE used by TLS ECH, MLS, Oblivious HTTP. KEM is
 * DHKEM(X25519, HKDF-SHA256); an envelope sealed here opens in any conformant
 * HPKE implementation.
 */
const HpkeKdf = { Sha256: 1, Sha512: 3 };
const HpkeAead = { Aes128Gcm: 1, Aes256Gcm: 2, ChaCha20Poly1305: 3, ExportOnly: 0xFFFF };
const HpkeMode = { Base: 0, Psk: 1, Auth: 2, AuthPsk: 3 };
const olen = (x) => (x ? u8(x).length : 0);
const optr = (x) => (x ? u8(x) : null);

/** An established one-directional HPKE context. close() when done. */
class HpkeContext {
  constructor(handle) { this._h = handle; }
  seal(plaintext, aad = null) { return ob(fn.hpkeSeal, this._h, optr(aad), olen(aad), u8(plaintext), u8(plaintext).length); }
  open(ciphertext, aad = null) { return ob(fn.hpkeOpen, this._h, optr(aad), olen(aad), u8(ciphertext), u8(ciphertext).length); }
  export(exporterContext, length) { return ob(fn.hpkeExport, this._h, optr(exporterContext), olen(exporterContext), length); }
  close() { if (this._h) { fn.hpkeCtxFree(this._h); this._h = null; } }
}

const Hpke = {
  Kdf: HpkeKdf, Aead: HpkeAead, Mode: HpkeMode,
  keygen() { return okp(fn.hpkeKeygen); },
  deriveKeyPair(ikm) { return okp(fn.hpkeDerive, u8(ikm), u8(ikm).length); },
  /** Sender key schedule. opts: { psk, pskId, skS } as needed by the mode. */
  setupS(kdf, aead, mode, recipientPublic, info, opts = {}) {
    const encBox = [{}];
    const h = oh(fn.hpkeSetupS, kdf, aead, mode, u8(recipientPublic), u8(recipientPublic).length,
      u8(info), u8(info).length, optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId),
      optr(opts.skS), olen(opts.skS), encBox);
    const enc = b(encBox[0]); fn.bufFree(encBox[0]);
    return { enc, context: new HpkeContext(h) };
  },
  /** Receiver key schedule. opts: { psk, pskId, pkS } as needed by the mode. */
  setupR(kdf, aead, mode, enc, recipientSecret, info, opts = {}) {
    const h = oh(fn.hpkeSetupR, kdf, aead, mode, u8(enc), u8(enc).length,
      u8(recipientSecret), u8(recipientSecret).length, u8(info), u8(info).length,
      optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId), optr(opts.pkS), olen(opts.pkS));
    return new HpkeContext(h);
  },
  /** Single-shot base-mode encryption -> { enc, ct }. */
  sealBase(kdf, aead, recipientPublic, info, plaintext, aad = null) {
    const s = Hpke.setupS(kdf, aead, HpkeMode.Base, recipientPublic, info);
    try { return { enc: s.enc, ct: s.context.seal(plaintext, aad) }; } finally { s.context.close(); }
  },
  /** Single-shot base-mode decryption. */
  openBase(kdf, aead, enc, recipientSecret, info, ciphertext, aad = null) {
    const r = Hpke.setupR(kdf, aead, HpkeMode.Base, enc, recipientSecret, info);
    try { return r.open(ciphertext, aad); } finally { r.close(); }
  },
};

/*
 * ECVRF: Verifiable Random Function (RFC 9381)
 * A public-key PRF: prove(sk, alpha) yields a unique 64-byte output plus a proof
 * anyone can verify with the public key. verify throws on an invalid proof.
 */
const Ecvrf = {
  keygen() { return okp(fn.ecvrfKeygen); },
  publicKey(secretKey) { return ob(fn.ecvrfPubkey, u8(secretKey), u8(secretKey).length); },
  prove(secretKey, alpha) { return ob(fn.ecvrfProve, u8(secretKey), u8(secretKey).length, u8(alpha), u8(alpha).length); },
  proofToHash(proof) { return ob(fn.ecvrfProofToHash, u8(proof), u8(proof).length); },
  /** Returns the 64-byte beta on success; throws if the proof is invalid. */
  verify(publicKey, alpha, proof) {
    return ob(fn.ecvrfVerify, u8(publicKey), u8(publicKey).length, u8(alpha), u8(alpha).length, u8(proof), u8(proof).length);
  },
};

/*
 * BBS: multi-message signatures + selective disclosure (BLS12-381)
 * Sign a vector of messages; derive a proof revealing only a chosen subset while
 * proving a valid signature covers all of them (anonymous credentials).
 */
const Bbs = {
  keygen(keyMaterial, keyInfo = null) {
    const k = okp(fn.bbsKeygen, u8(keyMaterial), u8(keyMaterial).length, keyInfo ? u8(keyInfo) : null, keyInfo ? u8(keyInfo).length : 0);
    if (k.publicKey.length === 0) throw new Error('cipherbird: bbs keygen failed (key material must be >= 32 bytes)');
    return k;
  },
  skToPk(secretKey) { return ob(fn.bbsSkToPk, u8(secretKey), u8(secretKey).length); },
  sign(secretKey, publicKey, header, messages) {
    const m = messages.map(u8);
    return ob(fn.bbsSign, u8(secretKey), u8(secretKey).length, u8(publicKey), u8(publicKey).length,
      u8(header), u8(header).length, m, m.map((x) => x.length), m.length);
  },
  verify(publicKey, signature, header, messages) {
    const m = messages.map(u8);
    return verdict(fn.bbsVerify(u8(publicKey), u8(publicKey).length, u8(signature), u8(signature).length,
      u8(header), u8(header).length, m, m.map((x) => x.length), m.length));
  },
  proofGen(publicKey, signature, header, ph, messages, disclosedIndexes) {
    const m = messages.map(u8);
    return ob(fn.bbsProofGen, u8(publicKey), u8(publicKey).length, u8(signature), u8(signature).length,
      u8(header), u8(header).length, u8(ph), u8(ph).length, m, m.map((x) => x.length), m.length,
      disclosedIndexes, disclosedIndexes.length);
  },
  proofVerify(publicKey, proof, header, ph, disclosedMessages, disclosedIndexes) {
    const m = disclosedMessages.map(u8);
    return verdict(fn.bbsProofVerify(u8(publicKey), u8(publicKey).length, u8(proof), u8(proof).length,
      u8(header), u8(header).length, u8(ph), u8(ph).length, m, m.map((x) => x.length), m.length,
      disclosedIndexes, disclosedIndexes.length));
  },

  /*
   * Per-verifier pseudonyms + blind issuance (draft -per-verifier-linkability-02).
   * The pseudonym ciphersuite is applied internally. Scalar inputs (proverNyms,
   * nymSecrets, secretProverBlind, signerNymEntropy) are 32-byte big-endian.
   */

  /** Commit committedMessages + proverNyms -> { commitmentWithProof, secretProverBlind }. */
  commitWithNym(committedMessages, proverNyms) {
    const cm = committedMessages.map(u8); const pm = proverNyms.map(u8);
    const outBlind = {};
    const cwp = ob(fn.bbsCommitWithNym, cm, cm.map((x) => x.length), cm.length,
      pm, pm.map((x) => x.length), pm.length, outBlind);
    const secretProverBlind = b(outBlind); fn.bufFree(outBlind);
    return { commitmentWithProof: cwp, secretProverBlind };
  },
  /** Blind-sign over the commitment + signer messages -> 80-byte signature. */
  blindSignWithNym(secretKey, publicKey, commitmentWithProof, header, messages, signerNymEntropy, lengthNymVector) {
    const m = messages.map(u8);
    return ob(fn.bbsBlindSignWithNym, u8(secretKey), u8(secretKey).length, u8(publicKey), u8(publicKey).length,
      u8(commitmentWithProof), u8(commitmentWithProof).length, u8(header), u8(header).length,
      m, m.map((x) => x.length), m.length, u8(signerNymEntropy), u8(signerNymEntropy).length, lengthNymVector);
  },
  /** nym_secrets = proverNyms with the last element += signerNymEntropy (concatenated 32-byte scalars). */
  finalizeNymSecrets(proverNyms, signerNymEntropy) {
    const pm = proverNyms.map(u8);
    return ob(fn.bbsFinalizeNymSecrets, pm, pm.map((x) => x.length), pm.length,
      u8(signerNymEntropy), u8(signerNymEntropy).length);
  },
  /** Deterministic pseudonym (48-byte compressed G1 point) for a context. */
  calculatePseudonym(contextId, nymSecrets) {
    const nm = nymSecrets.map(u8);
    return ob(fn.bbsCalculatePseudonym, u8(contextId), u8(contextId).length, nm, nm.map((x) => x.length), nm.length);
  },
  /** Pseudonym-bound selective-disclosure proof -> { proof, pseudonym }. */
  proofGenWithPseudonym(publicKey, signature, header, ph, contextId, signerMessages, committedMessages,
    secretProverBlind, nymSecrets, disclosedSignerIndexes, disclosedCommittedIndexes) {
    const sm = signerMessages.map(u8); const cm = committedMessages.map(u8); const nm = nymSecrets.map(u8);
    const outNym = {};
    const proof = ob(fn.bbsProofGenWithPseudonym, u8(publicKey), u8(publicKey).length,
      u8(signature), u8(signature).length, u8(header), u8(header).length, u8(ph), u8(ph).length,
      u8(contextId), u8(contextId).length, sm, sm.map((x) => x.length), sm.length,
      cm, cm.map((x) => x.length), cm.length, u8(secretProverBlind), u8(secretProverBlind).length,
      nm, nm.map((x) => x.length), nm.length,
      disclosedSignerIndexes, disclosedSignerIndexes.length,
      disclosedCommittedIndexes, disclosedCommittedIndexes.length, outNym);
    const pseudonym = b(outNym); fn.bufFree(outNym);
    return { proof, pseudonym };
  },
  /** Verify a pseudonym-bound proof. disclosedMessages/disclosedIndexes are the
   *  COMBINED signer+committed disclosures (committed index j passed as j+L+1). */
  proofVerifyWithPseudonym(publicKey, proof, header, ph, contextId, pseudonym, L, lengthNymVector,
    disclosedMessages, disclosedIndexes) {
    const m = disclosedMessages.map(u8);
    return verdict(fn.bbsProofVerifyWithPseudonym(u8(publicKey), u8(publicKey).length, u8(proof), u8(proof).length,
      u8(header), u8(header).length, u8(ph), u8(ph).length, u8(contextId), u8(contextId).length,
      u8(pseudonym), u8(pseudonym).length, L, lengthNymVector,
      m, m.map((x) => x.length), m.length, disclosedIndexes, disclosedIndexes.length));
  },

  /*
   * Standalone blind issuance (draft-irtf-cfrg-bbs-blind-signatures-02, no
   * pseudonyms). secretProverBlind is a 32-byte big-endian scalar.
   */

  /** Commit committedMessages -> { commitmentWithProof, secretProverBlind }. */
  blindCommit(committedMessages) {
    const cm = committedMessages.map(u8);
    const outBlind = {};
    const cwp = ob(fn.bbsBlindCommit, cm, cm.map((x) => x.length), cm.length, outBlind);
    const secretProverBlind = b(outBlind); fn.bufFree(outBlind);
    return { commitmentWithProof: cwp, secretProverBlind };
  },
  /** Blind-sign over the commitment + signer messages -> 80-byte signature. */
  blindSign(secretKey, publicKey, commitmentWithProof, header, messages) {
    const m = messages.map(u8);
    return ob(fn.bbsBlindSign, u8(secretKey), u8(secretKey).length, u8(publicKey), u8(publicKey).length,
      u8(commitmentWithProof), u8(commitmentWithProof).length, u8(header), u8(header).length,
      m, m.map((x) => x.length), m.length);
  },
  /** Verify a blind signature over messages + committedMessages using secretProverBlind. */
  verifyBlindSign(publicKey, signature, header, messages, committedMessages, secretProverBlind) {
    const m = messages.map(u8); const cm = committedMessages.map(u8);
    return verdict(fn.bbsVerifyBlindSign(u8(publicKey), u8(publicKey).length, u8(signature), u8(signature).length,
      u8(header), u8(header).length, m, m.map((x) => x.length), m.length,
      cm, cm.map((x) => x.length), cm.length, u8(secretProverBlind), u8(secretProverBlind).length));
  },

  /*
   * Canonical scalar helpers (issue #5). Both return a 32-byte big-endian
   * value strictly < r, ready to feed the pseudonym / blind-issuance API.
   */

  /** Deterministically map (msg, dst) -> canonical scalar in [0, r). Use for a
   *  stable per-holder nym seed: nymSeed = hashToScalar(memberSecret, dst). */
  hashToScalar(msg, dst) {
    return ob(fn.bbsHashToScalar, u8(msg), u8(msg).length, u8(dst), u8(dst).length);
  },
  /** A fresh cryptographically-random canonical scalar in [0, r) (32 bytes BE). */
  randomScalar() { return ob(fn.bbsRandomScalar); },
};

/*
 * OPRF: Oblivious Pseudorandom Function (RFC 9497)
 * Client blinds its input; server evaluates under its key without seeing it;
 * client unblinds to the PRF output. Privacy Pass, PSI, password hardening.
 */
const Oprf = {
  deriveKeyPair(seed, info = null) {
    const k = okp(fn.oprfDerive, u8(seed), u8(seed).length, info ? u8(info) : null, info ? u8(info).length : 0);
    if (k.publicKey.length === 0) throw new Error('cipherbird: oprf derive_keypair failed');
    return k;
  },
  blind(input) {
    const r = ostruct(fn.oprfBlind, u8(input), u8(input).length);
    const out = { blind: b(r.blind), blindedElement: b(r.blinded_element) };
    fn.oprfBlindFree(r);
    return out;
  },
  blindWithScalar(input, blindScalar) {
    const r = ostruct(fn.oprfBlindScalar, u8(input), u8(input).length, u8(blindScalar), u8(blindScalar).length);
    const out = { blind: b(r.blind), blindedElement: b(r.blinded_element) };
    fn.oprfBlindFree(r);
    return out;
  },
  blindEvaluate(secretKey, blindedElement) {
    return ob(fn.oprfBlindEval, u8(secretKey), u8(secretKey).length, u8(blindedElement), u8(blindedElement).length);
  },
  finalize(input, blindScalar, evaluatedElement) {
    return ob(fn.oprfFinalize, u8(input), u8(input).length, u8(blindScalar), u8(blindScalar).length, u8(evaluatedElement), u8(evaluatedElement).length);
  },
  evaluate(secretKey, input) {
    return ob(fn.oprfEvaluate, u8(secretKey), u8(secretKey).length, u8(input), u8(input).length);
  },
};

/*
 * OPAQUE: asymmetric PAKE (OPAQUE-3DH, ristretto255-SHA-512)
 * Client and server agree on a session key from a password that never leaves the
 * client and is never stored server-side. Registration, then a 3DH login.
 */
const Opaque = {
  registrationRequest(password) {
    const r = ostruct(fn.opaqueRegRequest, u8(password), u8(password).length);
    const out = { blind: b(r.blind), request: b(r.blinded_element) };
    fn.oprfBlindFree(r);
    return out;
  },
  registrationResponse(request, serverPublicKey, credentialIdentifier, oprfSeed) {
    return ob(fn.opaqueRegResponse, u8(request), u8(request).length, u8(serverPublicKey), u8(serverPublicKey).length,
      u8(credentialIdentifier), u8(credentialIdentifier).length, u8(oprfSeed), u8(oprfSeed).length);
  },
  finalizeRequest(password, blind, response, serverIdentity = null, clientIdentity = null) {
    const r = ostruct(fn.opaqueFinalize, u8(password), u8(password).length, u8(blind), u8(blind).length,
      u8(response), u8(response).length, optr(serverIdentity), olen(serverIdentity), optr(clientIdentity), olen(clientIdentity));
    const out = { record: b(r.record), exportKey: b(r.export_key) };
    fn.opaqueRecordFree(r);
    return out;
  },
  clientInit(password) {
    const r = ostruct(fn.opaqueClientInit, u8(password), u8(password).length);
    const out = { ke1: b(r.ke1), clientState: b(r.client_state) };
    fn.opaqueKe1Free(r);
    return out;
  },
  serverRespond(context, serverPrivateKey, serverPublicKey, record, credentialIdentifier, oprfSeed, ke1, serverIdentity = null, clientIdentity = null) {
    const r = ostruct(fn.opaqueServerRespond, u8(context), u8(context).length, u8(serverPrivateKey), u8(serverPrivateKey).length,
      u8(serverPublicKey), u8(serverPublicKey).length, u8(record), u8(record).length,
      u8(credentialIdentifier), u8(credentialIdentifier).length, u8(oprfSeed), u8(oprfSeed).length, u8(ke1), u8(ke1).length,
      optr(serverIdentity), olen(serverIdentity), optr(clientIdentity), olen(clientIdentity));
    const out = { ke2: b(r.ke2), serverState: b(r.server_state) };
    fn.opaqueKe2Free(r);
    return out;
  },
  /** Authenticates the server; throws on a wrong password / server auth failure. */
  clientFinish(clientState, ke2, context, serverIdentity = null, clientIdentity = null) {
    const r = ostruct(fn.opaqueClientFinish, u8(clientState), u8(clientState).length, u8(ke2), u8(ke2).length,
      u8(context), u8(context).length, optr(serverIdentity), olen(serverIdentity), optr(clientIdentity), olen(clientIdentity));
    const out = { ke3: b(r.ke3), sessionKey: b(r.session_key), exportKey: b(r.export_key) };
    fn.opaqueKe3Free(r);
    return out;
  },
  serverFinish(serverState, ke3) {
    return ob(fn.opaqueServerFinish, u8(serverState), u8(serverState).length, u8(ke3), u8(ke3).length);
  },
};

/* Public envelope metadata (no secrets). */
function sealedInspect(envelope) {
  const i = ostruct(fn.sealedInspect, u8(envelope), u8(envelope).length);
  if (!i.ok) throw new Error('cipherbird: unrecognizable sealed envelope');
  return {
    version: i.version, suite: i.suite, streaming: i.streaming === 1,
    fingerprint: Buffer.from(i.fingerprint), kemCiphertextLen: Number(i.kem_ciphertext_len),
  };
}
function sealedAddressedTo(envelope, recipientPublic) {
  return verdict(fn.sealedAddr(u8(envelope), u8(envelope).length, u8(recipientPublic), u8(recipientPublic).length));
}


/* Stateful RNGs, advanced steganography, composed carriers, FEC */

/** HMAC-DRBG (NIST SP 800-90A). Deterministic for a given seed. close() when done. */
class Drbg {
  constructor(handle) { this._h = handle; }
  /** Generate `n` (<= 65536) bytes, optionally mixing in `additional` for this call. */
  generate(n, additional = null) { return ob(fn.drbgGenerate, this._h, n, optr(additional), olen(additional)); }
  /** Reseed with fresh entropy plus optional additional input. */
  reseed(entropy, additional = null) {
    check(fn.drbgReseed(this._h, u8(entropy), u8(entropy).length, optr(additional), olen(additional)));
  }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.drbgFree(this._h); this._h = null; } }
}

/** Fortuna-style entropy pool: accumulates events and heals after compromise. */
class Fortuna {
  constructor(handle) { this._h = handle; }
  /** Add an entropy event from logical source `sourceId` (0..255). Distinct sources must use distinct ids. */
  addEntropy(sourceId, data) { check(fn.fortunaAdd(this._h, sourceId, u8(data), u8(data).length)); }
  /** Generate `n` bytes. Throws until the pool has reseeded at least once. */
  generate(n) { return ob(fn.fortunaGen, this._h, n); }
  /** Force a reseed now. */
  reseed() { check(fn.fortunaReseed(this._h)); }
  /** Reseed count; 0 means never seeded. */
  reseedCount() { return Number(fn.fortunaCount(this._h)); }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.fortunaFree(this._h); this._h = null; } }
}

const Rng = {
  /** Cryptographically-secure bytes straight from the OS CSPRNG: the right default. */
  bytes: (n) => ob(fn.random, n),
  /** Bytes made from physical noise measured during the call; slow, for keys and seeds. */
  trueBytes: (n) => ob(fn.trueRandom, n),
  /** Whether this platform can measure physical noise for trueBytes. */
  trueAvailable: () => fn.trueRandomAvailable() === 1,
  /** Instantiate an HMAC-DRBG from a caller-supplied seed. */
  drbg(entropy, { nonce = null, personalization = null } = {}) {
    return new Drbg(oh(fn.drbgInstantiate, u8(entropy), u8(entropy).length, optr(nonce), olen(nonce),
      optr(personalization), olen(personalization)));
  },
  /** Create a new, unseeded Fortuna pool. */
  fortuna() {
    return new Fortuna(oh(fn.fortunaNew));
  },
};

/** Media formats reported by StegoAdvanced.inspect(). */
const MediaFormat = {
  0: 'ppmImage', 1: 'wavAudio', 2: 'crvfVideo', 3: 'bmpImage', 4: 'pngImage', 5: 'flacAudio',
  6: 'aviVideo', 7: 'gifImage', 8: 'jpegImage', 9: 'mp3Audio', 10: 'mp4Video', 255: 'unknown',
};


const StegoAdvanced = {
  /** Embed under a key: placement is permuted, so without the key the bits cannot be located. */
  embedKeyed(coverPath, payload, outputPath, key) {
    check(fn.stegoEmbedKeyed(coverPath, u8(payload), u8(payload).length, outputPath, u8(key), u8(key).length));
  },
  /** Extract a keyed payload. Throws on the wrong key. */
  extractKeyed: (stegoPath, key) => ob(fn.stegoExtractKeyed, stegoPath, u8(key), u8(key).length),
  /** AEAD-encrypt then hide: the one to reach for by default. */
  embedEncrypted(coverPath, plaintext, outputPath, masterKey) {
    check(fn.stegoEmbedEncrypted(coverPath, u8(plaintext), u8(plaintext).length, outputPath, u8(masterKey), u8(masterKey).length));
  },
  /** Extract and decrypt. Fails closed on a wrong key or tampered carrier. */
  extractDecrypt: (stegoPath, masterKey) => ob(fn.stegoExtractDecrypt, stegoPath, u8(masterKey), u8(masterKey).length),
  /** Structural validity and true format (not the extension). */
  inspect: (path) => inspectionOf(ostruct(fn.stegoInspect, path)),
  /** Heuristic hidden-data probe. cipherbirdPayload true is conclusive; the statistics never prove absence. */
  detectHidden: (path) => hiddenReportOf(ostruct(fn.stegoDetectHidden, path)),
  /** Digest of decoded content rather than file bytes: stable across re-encoding. */
  contentDigest: (path) => ob(fn.stegoContentDigest, path),
};

function inspectionOf(r) {
  const detail = strOf(r.detail);
  fn.fileInspectionFree(r);
  return { parses: r.parses === 1, format: MediaFormat[r.format] ?? 'unknown', extensionMatches: r.ext_matches === 1,
           width: Number(r.width), height: Number(r.height), fileSize: Number(r.file_size), detail };
}

function hiddenReportOf(r) {
  const note = strOf(r.note);
  fn.hiddenDataReportFree(r);
  return { cipherbirdPayload: r.cipherbird_payload === 1, lsbChiSquare: r.lsb_chi_square,
           lsbEmbeddingLikelihood: r.lsb_embedding_likelihood, samplesAnalysed: Number(r.samples_analysed), note };
}

/*
 * Steganography on bytes: the engine reads the carrier from memory and
 * returns the carrier it writes, so nothing reaches the disk. `format` is
 * the MediaFormat wire value; lib/bytes.js maps names and extensions to it.
 */
const StegoBytes = {
  embed: (cover, format, payload) =>
    ob(fn.stegoEmbedBytes, u8(cover), u8(cover).length, format, u8(payload), u8(payload).length),
  extract: (stego, format) => ob(fn.stegoExtractBytes, u8(stego), u8(stego).length, format),
  capacity: (cover, format) => outCount(0, fn.stegoCapacityBytes, u8(cover), u8(cover).length, format),
  embedKeyed: (cover, format, payload, key) => ob(fn.stegoEmbedKeyedBytes,
    u8(cover), u8(cover).length, format, u8(payload), u8(payload).length, u8(key), u8(key).length),
  extractKeyed: (stego, format, key) =>
    ob(fn.stegoExtractKeyedBytes, u8(stego), u8(stego).length, format, u8(key), u8(key).length),
  embedEncrypted: (cover, format, plaintext, masterKey) => ob(fn.stegoEmbedEncryptedBytes,
    u8(cover), u8(cover).length, format, u8(plaintext), u8(plaintext).length, u8(masterKey), u8(masterKey).length),
  extractDecrypt: (stego, format, masterKey) => ob(fn.stegoExtractDecryptBytes,
    u8(stego), u8(stego).length, format, u8(masterKey), u8(masterKey).length),
  inspect: (bytes, format) => inspectionOf(ostruct(fn.stegoInspectBytes, u8(bytes), u8(bytes).length, format)),
  contentDigest: (bytes) => ob(fn.stegoContentDigestBytes, u8(bytes), u8(bytes).length),
  detectHidden: (bytes, format) => hiddenReportOf(ostruct(fn.stegoDetectHiddenBytes, u8(bytes), u8(bytes).length, format)),
};

const bytesArg = (b) => (b ? u8(b) : Buffer.alloc(0));
const pairs = (...items) => items.flatMap((b) => { const v = bytesArg(b); return [v, v.length]; });

/*
 * Media entropy, the suite's file-as-key and the composed seals on bytes:
 * key media, reference images and carriers are read from memory and never
 * reach the disk. The same bytes as a file give the same keys. `format` is
 * the MediaFormat wire value of the cover or carrier.
 */
const MediaBytes = {
  entropy(bytes, deterministic, minBitsPerByte, requireRct) {
    return oh(fn.entFromBytes, u8(bytes), u8(bytes).length, deterministic ? 1 : 0, minBitsPerByte, requireRct ? 1 : 0);
  },
  health: (bytes, maxBytes, floor) => healthReportOf(ostruct(fn.assessHealthBytes, u8(bytes), u8(bytes).length, maxBytes, floor)),
  key: (bytes) => ob(fn.keyFromBytes, u8(bytes), u8(bytes).length),
  seal(bytes, plaintext, aad) {
    return pktFrom(ostruct(fn.sealWithBytes, u8(bytes), u8(bytes).length, plaintext, aad));
  },
  open: (bytes, packet, aad) => ob(fn.openWithBytes, u8(bytes), u8(bytes).length, pktTo(packet), aad),
  suiteSeal: (pt, media, aad) => ob(fn.suiteSealWithMedia, ...pairs(pt, media, aad)),
  suiteOpen: (env, media, aad) => ob(fn.suiteOpenWithMedia, ...pairs(env, media, aad)),
  physicalSeal: (keyMedia, plaintext, aad, cover, format) =>
    ob(fn.physicalSealBytes, ...pairs(keyMedia, plaintext, aad, cover), format),
  physicalOpen: (keyMedia, aad, stego, format) => ob(fn.physicalOpenBytes, ...pairs(keyMedia, aad, stego), format),
  imageFactorSeal: (seed, image, plaintext, aad, cover, format) =>
    ob(fn.imageFactorSealBytes, ...pairs(seed, image, plaintext, aad, cover), format),
  imageFactorOpen: (seed, image, aad, stego, format) =>
    ob(fn.imageFactorOpenBytes, ...pairs(seed, image, aad, stego), format),
  hpkeStegoSeal(recipientPublic, plaintext, aad, info, cover, format) {
    const outEnc = {};
    const carrier = ob(fn.hpkeStegoSealBytes, ...pairs(recipientPublic, plaintext, aad, info, cover), format, outEnc);
    return { enc: takeBuf(outEnc), carrier };
  },
  hpkeStegoOpen: (recipientSecret, enc, aad, info, stego, format) =>
    ob(fn.hpkeStegoOpenBytes, ...pairs(recipientSecret, enc, aad, info, stego), format),
};

/** SP 800-90B health assessment of a file's entropy: the calibrated report with every number behind the verdict and a summary. */
function assessFileHealth(path, maxBytes = 1 << 20, floorBitsPerByte = 1.0) {
  return assessFileHealthV2(path, maxBytes, floorBitsPerByte);
}

/** Forward error correction schemes. */
const FecScheme = { none: 0, repetition3: 1, repetition5: 2, hamming74: 3 };

const Composed = {
  /** FEC-encode before embedding when the carrier may be degraded in transit. */
  fecEncode: (data, scheme) => ob(fn.fecEncode, u8(data), u8(data).length, scheme),
  /** FEC-decode, recovering `originalLength` bytes. */
  fecDecode: (data, scheme, originalLength) => ob(fn.fecDecode, u8(data), u8(data).length, scheme, originalLength),
  /** Seal under a key derived from a key-media file, hidden in a separate cover. Both files are needed to open. */
  physicalSeal({ keyMediaPath, plaintext, coverPath, outputPath, aad = null }) {
    check(fn.physicalSeal(keyMediaPath, u8(plaintext), u8(plaintext).length, optr(aad), olen(aad), coverPath, outputPath));
  },
  /** Recover a physicalSeal message. */
  physicalOpen: ({ keyMediaPath, stegoPath, aad = null }) => ob(fn.physicalOpen, keyMediaPath, optr(aad), olen(aad), stegoPath),
  /** Two factors: the OPRF secret (know) AND the exact reference image (have). */
  imageFactorSeal({ oprfSecretSeed, referenceImagePath, plaintext, coverPath, outputPath, aad = null }) {
    check(fn.imageFactorSeal(u8(oprfSecretSeed), u8(oprfSecretSeed).length, referenceImagePath,
            u8(plaintext), u8(plaintext).length, optr(aad), olen(aad), coverPath, outputPath));
  },
  /** Recover an imageFactorSeal message. */
  imageFactorOpen: ({ oprfSecretSeed, referenceImagePath, stegoPath, aad = null }) =>
    ob(fn.imageFactorOpen, u8(oprfSecretSeed), u8(oprfSecretSeed).length, referenceImagePath, optr(aad), olen(aad), stegoPath),
  /** Seal to an HPKE public key and hide it. Returns `enc`: transmit it alongside the carrier. */
  hpkeStegoSeal: ({ recipientPublic, plaintext, coverPath, outputPath, aad = null, info = null }) =>
    ob(fn.hpkeStegoSeal, u8(recipientPublic), u8(recipientPublic).length, u8(plaintext), u8(plaintext).length,
            optr(aad), olen(aad), optr(info), olen(info), coverPath, outputPath),
  /** Open an hpkeStegoSeal carrier with the recipient secret and the `enc` value. */
  hpkeStegoOpen: ({ recipientSecret, enc, stegoPath, aad = null, info = null }) =>
    ob(fn.hpkeStegoOpen, u8(recipientSecret), u8(recipientSecret).length, u8(enc), u8(enc).length,
            optr(aad), olen(aad), optr(info), olen(info), stegoPath),
};


/*
 * Security profiles and composable recipes
 *
 * SecurityProfile sets every algorithm parameter consistently, so "use the
 * strongest thing available" is one word rather than a dozen constants.
 *
 * Recipe stacks the library's protections in combination: derive a key, cascade
 * several AEADs, sign, add error correction, hide the result in a carrier.
 *
 * Composition only: every step is an existing, vetted operation. What the
 * recipe adds is the plumbing that is easy to get wrong by hand: every layer is
 * keyed by HKDF under a distinct info string so no key is reused, the header
 * describing the recipe is authenticated as AAD by every layer, the order
 * (sign -> encrypt -> correct -> conceal) is fixed, and everything fails closed.
 *
 * The envelope is a library-native format, and is identical across every
 * CipherBird binding: an envelope sealed here opens in Dart, Go or Swift.
 */

/*
 * Extension points
 *
 * Three base classes can be subclassed and plugged into a Recipe:
 * ProtectionLayer : one authenticated-encryption layer in the cascade.
 * KeySource       : where the 32-byte root key comes from.
 * SignatureScheme : how the plaintext is signed and verified.
 * The library's own implementations extend the same classes, so a custom one
 * is a first-class citizen. To compose several ciphers into ONE layer, extend
 * CascadeLayer.
 *
 * What the recipe keeps for itself, whatever you plug in: a layer never chooses
 * its key (it receives a fresh 32-byte key per layer per envelope, HKDF-derived
 * under salt + wireName); a layer cannot opt out of the AAD; the order is fixed
 * (sign -> encrypt -> correct -> conceal); a KeySource must return exactly 32
 * bytes; ids 0-127 are reserved: custom parts must use 128-255, enforced so a
 * custom part can never shadow a built-in.
 *
 * Cross-language: built-in ids open in every CipherBird binding. A custom part
 * opens only where the same id + wireName + algorithm is registered: and since
 * wireName feeds the key derivation, a mismatched implementation fails the AEAD
 * tag rather than yielding garbage.
 */

/*
 * Module-private marker: only classes defined in this file carry it, so a
 * subclass cannot claim a reserved id by pretending to be built in.
 */
const BUILTIN = Symbol('cipherbird.builtin');
const CUSTOM_ID_MIN = 128, CUSTOM_ID_MAX = 255;

function requireValidId(part, what) {
  if (part == null || typeof part.id !== 'number') throw new TypeError(`cipherbird: ${what} must have a numeric id`);
  if (part[BUILTIN]) return;
  if (!Number.isInteger(part.id) || part.id < CUSTOM_ID_MIN || part.id > CUSTOM_ID_MAX) {
    throw new RangeError(`cipherbird: custom ${what} ids must be in ${CUSTOM_ID_MIN}..${CUSTOM_ID_MAX} (0-127 are reserved), got ${part.id}`);
  }
}

/**
 * One authenticated-encryption layer in a Recipe cascade.
 *
 * Subclass it to add your own layer, then ProtectionLayer.register() it (on
 * the opening side too: the envelope stores only the id). Contract: seal()
 * must be authenticated encryption that binds `aad`, and open() must throw on
 * any modification. The key is fresh per layer per envelope: never reuse it.
 *
 *   class MyLayer extends cipherbird.ProtectionLayer {
 *     get id() { return 200; }
 *     get wireName() { return 'my-xchacha'; }
 *     seal(api, key, aad, pt) { return api.xchacha20Encrypt(pt, key, aad); }
 *     open(api, key, aad, ct) { return api.xchacha20Decrypt(ct, key, aad); }
 *   }
 */
class ProtectionLayer {
  /** Recorded in the envelope header. Built-ins use 1-4; custom 128-255. */
  get id() { throw new Error('ProtectionLayer.id not implemented'); }
  /** Feeds this layer's HKDF info string. Part of the wire format. */
  get wireName() { throw new Error('ProtectionLayer.wireName not implemented'); }
  seal(/* api, key, aad, plaintext */) { throw new Error('ProtectionLayer.seal not implemented'); }
  open(/* api, key, aad, ciphertext */) { throw new Error('ProtectionLayer.open not implemented'); }

  /** Make a custom layer resolvable by id when opening. Re-registering an id under another wireName is refused. */
  static register(layer) {
    requireValidId(layer, 'layer');
    const existing = LAYER_REGISTRY.get(layer.id);
    if (existing && existing.wireName !== layer.wireName) {
      throw new Error(`cipherbird: layer id ${layer.id} is already registered as '${existing.wireName}'`);
    }
    LAYER_REGISTRY.set(layer.id, layer);
  }
  static _resolve(id) {
    const l = LAYER_REGISTRY.get(id);
    if (!l) throw new Error(`cipherbird: unknown protection layer id ${id}: ProtectionLayer.register() it before opening`);
    return l;
  }
}

class XChaCha20Layer extends ProtectionLayer {
  get id() { return 1; } get wireName() { return 'xchacha20Poly1305'; }
  seal(a, k, aad, p) { return a.xchacha20Encrypt(p, k, aad); }
  open(a, k, aad, c) { return a.xchacha20Decrypt(c, k, aad); }
}
class Aes256GcmLayer extends ProtectionLayer {
  get id() { return 2; } get wireName() { return 'aes256Gcm'; }
  seal(a, k, aad, p) { return a.aes256gcmEncrypt(p, k, aad); }
  open(a, k, aad, c) { return a.aes256gcmDecrypt(c, k, aad); }
}
class CommittingLayer extends ProtectionLayer {
  get id() { return 3; } get wireName() { return 'committing'; }
  seal(a, k, aad, p) { return a.committingEncrypt(p, k, aad); }
  open(a, k, aad, c) { return a.committingDecrypt(c, k, aad); }
}
class MolecularLayer extends ProtectionLayer {
  get id() { return 4; } get wireName() { return 'molecular'; }
  seal(a, k, aad, p) { return a.molecularSealWithKey(p, k, aad); }
  open(a, k, aad, c) { return a.molecularOpenWithKey(c, k, aad); }
}
for (const C of [XChaCha20Layer, Aes256GcmLayer, CommittingLayer, MolecularLayer]) C.prototype[BUILTIN] = true;

/** Large nonce, no timing-sensitive tables. */
ProtectionLayer.xchacha20Poly1305 = Object.freeze(new XChaCha20Layer());
/** A different cipher family from ChaCha. */
ProtectionLayer.aes256Gcm = Object.freeze(new Aes256GcmLayer());
/** Binds the ciphertext to exactly one key. */
ProtectionLayer.committing = Object.freeze(new CommittingLayer());
/** A full MolecularVault as one layer. */
ProtectionLayer.molecular = Object.freeze(new MolecularLayer());

const LAYER_REGISTRY = new Map([
  [1, ProtectionLayer.xchacha20Poly1305], [2, ProtectionLayer.aes256Gcm],
  [3, ProtectionLayer.committing], [4, ProtectionLayer.molecular],
]);

/**
 * A layer that is itself a mixture of layers: the way to compose several
 * encryptions into one custom type.
 *
 *   class BeltAndBraces extends cipherbird.CascadeLayer {
 *     constructor() { super({ id: 201, wireName: 'belt-and-braces',
 *       layers: [cipherbird.ProtectionLayer.xchacha20Poly1305, new MyLayer()] }); }
 *   }
 *
 * Each inner layer receives its own sub-key, HKDF-derived from this layer's key
 * under the inner index and wireName, so nesting never collapses two ciphers
 * onto one key. The AAD is bound by every inner layer. Cascades nest.
 */
class CascadeLayer extends ProtectionLayer {
  constructor({ id, wireName, layers }) {
    super();
    if (!layers || layers.length === 0) throw new Error(`cipherbird: CascadeLayer '${wireName}' has no layers`);
    this._id = id; this._wireName = wireName; this.layers = [...layers];
  }
  get id() { return this._id; }
  get wireName() { return this._wireName; }
  _subKey(api, key, i) {
    return api.hkdfDerive(key, { info: Buffer.from(`${this.wireName}/${i}/${this.layers[i].wireName}`), outLen: 32 });
  }
  seal(api, key, aad, plaintext) {
    let body = plaintext;
    this.layers.forEach((l, i) => { body = l.seal(api, this._subKey(api, key, i), aad, body); });
    return body;
  }
  open(api, key, aad, ciphertext) {
    let body = ciphertext;
    for (let i = this.layers.length - 1; i >= 0; i--) body = this.layers[i].open(api, this._subKey(api, key, i), aad, body);
    return body;
  }
}

/**
 * Where a Recipe's 32-byte root key comes from. Subclass it for a hardware
 * token, a KMS, a keyring unlock: anything that can produce the same 32 bytes
 * again when opening. The recipe refuses any other length.
 */
class KeySource {
  /** Recorded in the envelope header. Built-ins use 0-2; custom 128-255. */
  get id() { throw new Error('KeySource.id not implemented'); }
  get label() { throw new Error('KeySource.label not implemented'); }
  /** `salt` is fresh per envelope; ops/memory are the recipe's Argon2id cost. */
  deriveRoot(/* api, salt, argon2Ops, argon2Memory */) { throw new Error('KeySource.deriveRoot not implemented'); }
}
/** A 32-byte full-entropy key used as-is. */
class RawKeySource extends KeySource {
  constructor(key) {
    super();
    const k = u8(key);
    if (k.length !== 32) throw new Error(`cipherbird: root key must be exactly 32 bytes, got ${k.length}`);
    this._key = Buffer.from(k);
  }
  get id() { return 0; } get label() { return 'raw'; }
  deriveRoot() { return this._key; }
}
/** A passphrase stretched with Argon2id. */
class PassphraseKeySource extends KeySource {
  constructor(passphrase) { super(); this._passphrase = passphrase; }
  get id() { return 1; } get label() { return 'passphrase'; }
  deriveRoot(api, salt, ops, mem) { return api.argon2idDerive(this._passphrase, salt, 32, ops, mem); }
}
/**
 * The key derived deterministically from a media file. Uses the reproducible
 * entropy path; keyFromFile mixes in fresh system entropy and so could never
 * reopen its own envelope.
 */
class KeyFileSource extends KeySource {
  constructor(path) { super(); this._path = path; }
  get id() { return 2; } get label() { return 'keyFile'; }
  deriveRoot(api) {
    const h = api.entropyFromFileDeterministic(this._path);
    try { return api.entropySymmetricKey(h); } finally { api.entropyFree(h); }
  }
}
/**
 * A media buffer as the key: the same bytes always yield the same key. The
 * in-memory counterpart of KeyFileSource, for a photo held in memory; uses
 * the deterministic entropy path for the same reason.
 */
class KeyBytesSource extends KeySource {
  constructor(bytes) { super(); this._bytes = Buffer.from(u8(bytes)); }
  get id() { return 3; } get label() { return 'keyBytes'; }
  deriveRoot(api) {
    const h = api.entropyFromBytes(this._bytes, { deterministic: true });
    try { return api.entropySymmetricKey(h); } finally { api.entropyFree(h); }
  }
}
for (const C of [RawKeySource, PassphraseKeySource, KeyFileSource, KeyBytesSource]) C.prototype[BUILTIN] = true;

/**
 * How a Recipe signs and verifies the plaintext. Subclass it for another
 * algorithm; a scheme holding only a public key should throw from sign().
 * The signature is applied before encryption, so it stays confidential.
 */
class SignatureScheme {
  /** Recorded in the envelope header. Built-ins use 1-2; custom 128-255. */
  get id() { throw new Error('SignatureScheme.id not implemented'); }
  get label() { throw new Error('SignatureScheme.label not implemented'); }
  sign(/* api, message */) { throw new Error('SignatureScheme.sign not implemented'); }
  verify(/* api, message, signature */) { throw new Error('SignatureScheme.verify not implemented'); }
}
/** Ed25519: pass `secretKey` to sign, `publicKey` to verify, or both. */
class Ed25519Signature extends SignatureScheme {
  constructor({ secretKey = null, publicKey = null } = {}) {
    super();
    this._sk = secretKey ? Buffer.from(u8(secretKey)) : null;
    this._pk = publicKey ? Buffer.from(u8(publicKey)) : null;
  }
  get id() { return 1; } get label() { return 'ed25519'; }
  sign(api, m) { if (!this._sk) throw new Error('cipherbird: Ed25519Signature has no secret key'); return api.ed25519Sign(m, this._sk); }
  verify(api, m, sig) { return !!this._pk && api.ed25519Verify(m, sig, this._pk); }
}
/** Ed25519 + ML-DSA-65: a forgery needs breaking both. */
class HybridSignature extends SignatureScheme {
  constructor({ secretKey = null, publicKey = null } = {}) {
    super();
    this._sk = secretKey ? Buffer.from(u8(secretKey)) : null;
    this._pk = publicKey ? Buffer.from(u8(publicKey)) : null;
  }
  get id() { return 2; } get label() { return 'hybrid'; }
  sign(api, m) { if (!this._sk) throw new Error('cipherbird: HybridSignature has no secret key'); return api.hybridSigSign(m, this._sk); }
  verify(api, m, sig) { return !!this._pk && api.hybridSigVerify(m, sig, this._pk); }
}
for (const C of [Ed25519Signature, HybridSignature]) C.prototype[BUILTIN] = true;

/** Built-in scheme selector for the signedBy() shorthand. */
const SignatureAlgorithm = { none: 0, ed25519: 1, hybrid: 2 };

/** Coherent algorithm parameter sets, from ordinary to maximal. */
const SecurityProfile = {
  balanced: 'balanced',
  high: 'high',
  maximum: 'maximum',
  /** Every parameter for a profile, moving together so they cannot be mismatched. */
  params(profile) {
    switch (profile) {
      case 'maximum': return {
        mlKemLevel: 2, mlDsaLevel: 2, slhDsaLevel: 4, slhDsaHash: 1,
        sealedTier: SealedTier.Fortress, kdfPreset: 1, argon2Ops: 4, argon2Memory: 512 * 1024 * 1024,
        cascade: [ProtectionLayer.xchacha20Poly1305, ProtectionLayer.aes256Gcm, ProtectionLayer.committing],
      };
      case 'high': return {
        mlKemLevel: 1, mlDsaLevel: 1, slhDsaLevel: 3, slhDsaHash: 0,
        sealedTier: SealedTier.Flagship, kdfPreset: 1, argon2Ops: 3, argon2Memory: 256 * 1024 * 1024,
        cascade: [ProtectionLayer.xchacha20Poly1305, ProtectionLayer.aes256Gcm],
      };
      default: return {
        mlKemLevel: 1, mlDsaLevel: 1, slhDsaLevel: 1, slhDsaHash: 0,
        sealedTier: SealedTier.Flagship, kdfPreset: 0, argon2Ops: 2, argon2Memory: 64 * 1024 * 1024,
        cascade: [ProtectionLayer.xchacha20Poly1305],
      };
    }
  },
};

const RECIPE_MAGIC = Buffer.from('CLRC');
const FEC_MAGIC = Buffer.from('CLFC');
const RECIPE_VERSION = 1;
const RECIPE_SALT_LEN = 16;

/**
 * A composable protection pipeline. Describe what you want once, then seal and
 * open with the same recipe; the envelope carries its own descriptor.
 *
 *   const r = cipherbird.recipe('maximum')
 *       .withPassphrase('correct horse battery staple')
 *       .signedBy(id.secretKey, cipherbird.SignatureAlgorithm.hybrid)
 *       .verifiedBy(id.publicKey);
 *   const env = r.seal(secret);
 */
class Recipe {
  constructor(api, profile = SecurityProfile.balanced) {
    this._api = api;
    this.profile = profile;
    const p = SecurityProfile.params(profile);
    this._layers = [...p.cascade];
    this._argonOps = p.argon2Ops;
    this._argonMem = p.argon2Memory;
    this._source = null;
    this._signer = null; this._verifier = null; this._verifierKey = null;
    this._fec = FecScheme.none;
  }

  /** Use any KeySource: a built-in or your own subclass. */
  withKeySource(source) {
    if (!(source instanceof KeySource)) throw new TypeError('cipherbird: withKeySource expects a KeySource');
    requireValidId(source, 'key source'); this._source = source; return this;
  }

  /** Derive the root key from a passphrase with Argon2id. */
  withPassphrase(passphrase) { return this.withKeySource(new PassphraseKeySource(passphrase)); }

  /** Use a 32-byte full-entropy key directly (KEM secret, keyring unlock, token). */
  withKey(key) { return this.withKeySource(new RawKeySource(key)); }

  /** Derive the root key deterministically from a media file: "the file is the key". */
  withKeyFile(path) { return this.withKeySource(new KeyFileSource(path)); }

  /** Replace the cascade with exactly these layers, innermost first. */
  withLayers(layers) {
    if (!layers || layers.length === 0) throw new Error('cipherbird: a recipe needs at least one layer');
    layers.forEach((l) => Recipe._checkLayer(l));
    this._layers = [...layers]; return this;
  }

  /** Append one more layer on the outside of the cascade. */
  addLayer(layer) { Recipe._checkLayer(layer); this._layers.push(layer); return this; }

  static _checkLayer(l) {
    if (!(l instanceof ProtectionLayer)) throw new TypeError('cipherbird: layers must be ProtectionLayer instances');
    requireValidId(l, 'layer');
  }

  /** Override the Argon2id cost. Only meaningful with withPassphrase. */
  argon2Cost({ ops, memoryBytes } = {}) {
    if (ops !== undefined) this._argonOps = ops;
    if (memoryBytes !== undefined) this._argonMem = memoryBytes;
    return this;
  }

  /** Sign with any SignatureScheme: a built-in or your own subclass. */
  signedWith(scheme) {
    if (!(scheme instanceof SignatureScheme)) throw new TypeError('cipherbird: signedWith expects a SignatureScheme');
    requireValidId(scheme, 'signature scheme'); this._signer = scheme; return this;
  }

  /** Verify with any SignatureScheme. Required for a custom scheme. */
  verifiedWith(scheme) {
    if (!(scheme instanceof SignatureScheme)) throw new TypeError('cipherbird: verifiedWith expects a SignatureScheme');
    requireValidId(scheme, 'signature scheme'); this._verifier = scheme; this._verifierKey = null; return this;
  }

  /** Sign the plaintext before encryption with a built-in scheme. */
  signedBy(secretKey, algorithm = SignatureAlgorithm.ed25519) {
    switch (algorithm) {
      case SignatureAlgorithm.ed25519: return this.signedWith(new Ed25519Signature({ secretKey }));
      case SignatureAlgorithm.hybrid: return this.signedWith(new HybridSignature({ secretKey }));
      default: throw new Error('cipherbird: signedBy needs a real algorithm');
    }
  }

  /**
   * The public key open() must verify against. Works for either built-in
   * scheme: the envelope records which one. A custom SignatureScheme must be
   * supplied through verifiedWith().
   */
  verifiedBy(publicKey) { this._verifier = null; this._verifierKey = Buffer.from(u8(publicKey)); return this; }

  /** Apply forward error correction to the finished envelope. */
  withFec(scheme) { this._fec = scheme; return this; }

  /** Human-readable summary: useful in logs and review. */
  describe() {
    const layers = this._layers.map((l) => l.wireName).join(' -> ');
    let out = `Recipe(${this.profile})\n  key      : ${this._source ? this._source.label : '(unset)'}\n`
            + `  layers   : ${layers}\n  signature: ${this._signer ? this._signer.label : 'none'}\n  fec      : ${this._fec}\n`;
    if (this._source instanceof PassphraseKeySource) {
      out += `  argon2id : ops=${this._argonOps}, mem=${Math.floor(this._argonMem / (1024 * 1024))}MiB\n`;
    }
    return out;
  }

  /** Protect `plaintext` and return the envelope. */
  seal(plaintext) {
    const source = this._requireSource();
    const salt = this._api.randomBytes(RECIPE_SALT_LEN);
    const header = this._buildHeader(source, salt);
    const root = this._rootKey(source, salt, this._argonOps, this._argonMem);

    let body = u8(plaintext);
    if (this._signer) body = prefixLengthed(this._signer.sign(this._api, body), body);
    this._layers.forEach((layer, i) => { body = this._applyLayer(layer, i, root, salt, header, body, true); });

    const envelope = Buffer.concat([header, body]);
    return this._fec === FecScheme.none ? envelope : this._wrapFec(envelope);
  }

  /** Recover the plaintext. Throws on a wrong key, an altered byte, or a bad signature. */
  open(envelope) {
    const source = this._requireSource();
    const inner = this._unwrapFec(u8(envelope));
    const h = this._parseHeader(inner, source);
    const root = this._rootKey(source, h.salt, h.ops, h.memory);

    let body = inner.subarray(h.header.length);
    for (let i = h.layers.length - 1; i >= 0; i--) {
      body = this._applyLayer(h.layers[i], i, root, h.salt, h.header, body, false);
    }
    if (h.signatureId === SignatureAlgorithm.none) return body;

    const [sig, plaintext] = splitLengthed(body);
    const verifier = this._verifier || this._builtinVerifier(h.signatureId);
    if (!verifier) {
      if (this._verifierKey) {
        throw new Error(`cipherbird: envelope was signed with scheme id ${h.signatureId}, which is not a built-in: `
                      + 'supply that SignatureScheme with verifiedWith()');
      }
      throw new Error('cipherbird: envelope is signed but no verifier was supplied: '
                    + 'call verifiedBy()/verifiedWith() so the signature is actually checked');
    }
    if (verifier.id !== h.signatureId) {
      throw new Error(`cipherbird: envelope was signed with scheme id ${h.signatureId}, but the verifier is '${verifier.label}' (id ${verifier.id})`);
    }
    if (!verifier.verify(this._api, plaintext, sig)) throw new Error('cipherbird: signature verification failed');
    return plaintext;
  }

  /** Seal and hide the envelope inside a carrier. Defence-in-depth, not the boundary. */
  sealIntoCarrier(plaintext, { coverPath, outputPath }) {
    this._api.stegoEmbed(coverPath, this.seal(plaintext), outputPath);
  }

  /** Extract and open an envelope written by sealIntoCarrier. */
  openFromCarrier(stegoPath) { return this.open(this._api.stegoExtract(stegoPath)); }

  /* internals */

  _requireSource() {
    if (!this._source) throw new Error('cipherbird: no key set: call withKey/withPassphrase/withKeyFile/withKeySource');
    return this._source;
  }

  _builtinVerifier(id) {
    if (!this._verifierKey) return null;
    if (id === SignatureAlgorithm.ed25519) return new Ed25519Signature({ publicKey: this._verifierKey });
    if (id === SignatureAlgorithm.hybrid) return new HybridSignature({ publicKey: this._verifierKey });
    return null;
  }

  _rootKey(source, salt, ops, mem) {
    const root = u8(source.deriveRoot(this._api, salt, ops, mem));
    if (root.length !== 32) {
      throw new Error(`cipherbird: key source '${source.label}' produced ${root.length} bytes; the root key must be exactly 32`);
    }
    return root;
  }

  _layerKey(root, salt, index, layer) {
    const info = Buffer.from(`cryptolib/recipe/v1/layer${index}/${layer.wireName}`);
    return this._api.hkdfDerive(root, { salt, info, outLen: 32 });
  }

  _applyLayer(layer, index, root, salt, header, data, seal) {
    const key = this._layerKey(root, salt, index, layer);
    return seal ? layer.seal(this._api, key, header, data) : layer.open(this._api, key, header, data);
  }

  _buildHeader(source, salt) {
    const sigId = this._signer ? this._signer.id : SignatureAlgorithm.none;
    const head = Buffer.from([...RECIPE_MAGIC, RECIPE_VERSION, source.id, sigId, this._layers.length, ...this._layers.map((l) => l.id)]);
    const costs = Buffer.alloc(8);
    costs.writeUInt32BE(this._argonOps, 0);
    costs.writeUInt32BE(this._argonMem, 4);
    return Buffer.concat([head, u8(salt), costs]);
  }

  _parseHeader(env, source) {
    if (env.length < 8 + RECIPE_SALT_LEN + 8) throw new Error('cipherbird: envelope too short');
    if (!env.subarray(0, 4).equals(RECIPE_MAGIC)) throw new Error('cipherbird: not a CryptoRecipe envelope');
    if (env[4] !== RECIPE_VERSION) throw new Error(`cipherbird: unsupported envelope version ${env[4]}`);
    if (env[5] !== source.id) {
      throw new Error(`cipherbird: envelope was sealed with key source id ${env[5]}, `
                    + `but this recipe is configured for '${source.label}' (id ${source.id})`);
    }
    const signatureId = env[6];
    const layerCount = env[7];
    const headerLen = 8 + layerCount + RECIPE_SALT_LEN + 8;
    if (env.length < headerLen) throw new Error('cipherbird: truncated envelope header');
    const layers = [];
    for (let i = 0; i < layerCount; i++) layers.push(ProtectionLayer._resolve(env[8 + i]));
    const salt = Buffer.from(env.subarray(8 + layerCount, 8 + layerCount + RECIPE_SALT_LEN));
    const costs = env.subarray(8 + layerCount + RECIPE_SALT_LEN, headerLen);
    return { header: Buffer.from(env.subarray(0, headerLen)), layers, salt, signatureId,
             ops: costs.readUInt32BE(0), memory: costs.readUInt32BE(4) };
  }

  _wrapFec(envelope) {
    const encoded = this._api.Composed.fecEncode(envelope, this._fec);
    const head = Buffer.alloc(9);
    FEC_MAGIC.copy(head, 0);
    head[4] = this._fec;
    head.writeUInt32BE(envelope.length, 5);
    return Buffer.concat([head, encoded]);
  }

  _unwrapFec(data) {
    if (data.length < 9 || !data.subarray(0, 4).equals(FEC_MAGIC)) return data;
    const scheme = data[4];
    const originalLen = data.readUInt32BE(5);
    return this._api.Composed.fecDecode(data.subarray(9), scheme, originalLen);
  }
}

function prefixLengthed(prefix, rest) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(u8(prefix).length, 0);
  return Buffer.concat([len, u8(prefix), u8(rest)]);
}

function splitLengthed(data) {
  if (data.length < 4) throw new Error('cipherbird: malformed signed payload');
  const n = data.readUInt32BE(0);
  if (data.length < 4 + n) throw new Error('cipherbird: malformed signed payload');
  return [Buffer.from(data.subarray(4, 4 + n)), Buffer.from(data.subarray(4 + n))];
}


/* Incremental BLAKE3 + Noise XX secure channel */

/** Incremental BLAKE3. Digest equals blake3() over the concatenation. Not thread-safe. close() when done. */
class Blake3Hasher {
  constructor(handle) { this._h = handle; }
  /** Feed bytes. Throws after finalize(). */
  update(data) {
    check(fn.b3Update(this._h, u8(data), u8(data).length));
  }
  /** Produce the digest; outLen 0 = 32 bytes, larger uses extendable output. No further updates afterwards. */
  finalize(outLen = 0) { return ob(fn.b3Finalize, this._h, outLen); }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.b3Free(this._h); this._h = null; } }
}

/**
 * Noise_XX_25519_ChaChaPoly_SHA256: mutual static-key authentication + forward secrecy.
 *
 * Handshake: initiator writeMessage, responder readMessage+writeMessage, initiator
 * readMessage+writeMessage, responder readMessage; then both split(). Handles are
 * NOT thread-safe (decryptAt is re-entrant, see there). close() when done.
 */
class Noise {
  constructor(handle) { this._h = handle; }
  /** Next handshake message on this side's turn, embedding an optional payload. */
  writeMessage(payload = null) { return ob(fn.noiseWrite, this._h, optr(payload), olen(payload)); }
  /** Consume the peer's handshake message; returns its embedded payload. */
  readMessage(message) { return ob(fn.noiseRead, this._h, u8(message), u8(message).length); }
  /** True once all three handshake messages are processed. */
  handshakeFinished() { return fn.noiseFinished(this._h) === 1; }
  /** 32-byte channel-binding value both sides agree on after the handshake. */
  handshakeHash() { return ob(fn.noiseHash, this._h); }
  /** The peer's static X25519 public key learned in the handshake: pin it to stop MITM. */
  remoteStatic() { return ob(fn.noiseRemote, this._h); }
  /** Derive the transport states (Noise Split). Throws if unfinished or already split. */
  split() { check(fn.noiseSplit(this._h)); }
  /** Seal one transport record (after split). */
  encrypt(plaintext, ad = null) { return ob(fn.noiseEnc, this._h, u8(plaintext), u8(plaintext).length, optr(ad), olen(ad)); }
  /** Open the next record in sequence (after split). */
  decrypt(ciphertext, ad = null) { return ob(fn.noiseDec, this._h, u8(ciphertext), u8(ciphertext).length, optr(ad), olen(ad)); }
  /**
   * Open the record sent at `nonceCounter` WITHOUT advancing the session counter, so
   * several records can be opened at once. Caller's duty: use each sender counter
   * (from 0 per direction) at most once and reassemble in order: statelessly a
   * replay looks like a fresh record. Do not mix with encrypt/decrypt concurrently.
   * There is deliberately no explicit-nonce encrypt (nonce reuse leaks the key).
   */
  decryptAt(nonceCounter, ciphertext, ad = null) {
    return ob(fn.noiseDecAt, this._h, BigInt(nonceCounter), u8(ciphertext), u8(ciphertext).length, optr(ad), olen(ad));
  }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.noiseFree(this._h); this._h = null; } }
}

/** Incremental BLAKE3; pass a 32-byte key for keyed (MAC) mode. */
function blake3Hasher(key = null) {
  if (key !== null && u8(key).length !== 32) throw new Error('cipherbird: BLAKE3 key must be exactly 32 bytes');
  const h = oh(fn.b3Create, optr(key), olen(key));
  return new Blake3Hasher(h);
}

/** Create a Noise XX state from this side's X25519 keypair (see x25519Keygen). Both sides must use the same prologue. */
function noise(initiator, staticPublic, staticSecret, prologue = null) {
  if (u8(staticPublic).length !== 32 || u8(staticSecret).length !== 32) throw new Error('cipherbird: Noise static keys must be 32 bytes each');
  const h = oh(fn.noiseCreate, initiator ? 1 : 0, u8(staticPublic), 32, u8(staticSecret), 32, optr(prologue), olen(prologue));
  return new Noise(h);
}


/*
 * Everything below mirrors the Dart packages one to one: X-Wing, HPKE with a
 * chosen KEM, Suite v2, Session v2, live entropy, the calibrated health
 * report, keyring hardware slots and the FIPS profile.
 */

/* Call f(...args, &CryptoKemEncapsResult) and return { ciphertext, sharedSecret }. */
function kemOut(f, ...args) {
  const r = ostruct(f, ...args);
  const ss = b(r.shared_secret), ct = b(r.ciphertext); fn.kemFree(r);
  return { ciphertext: ct, sharedSecret: ss };
}

/* X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem): public key 1216 bytes, secret key the 32-byte seed. */
const XWing = {
  keygen() { return okp(fn.xwKeygen); },
  /** The key pair a 32-byte seed expands to. */
  keypairFromSeed(seed) {
    const s = seedOfLength(seed, (n) => n === 32, 'X-Wing seed must be 32 bytes');
    return requiredKp(okp(fn.xwFromSeed, s, s.length), 'X-Wing');
  },
  /** Returns { ciphertext (1120 bytes), sharedSecret (32 bytes) }. */
  encapsulate(publicKey) {
    return kemOut(fn.xwEncaps, u8(publicKey), u8(publicKey).length);
  },
  decapsulate(ciphertext, secretKey) {
    return ob(fn.xwDecaps, u8(ciphertext), u8(ciphertext).length, u8(secretKey), u8(secretKey).length);
  },
};

/* HPKE with a selectable KEM; values are the IANA HPKE KEM identifiers. */
const HpkeKem = { DhkemX25519: 0x0020, MlKem768: 0x0041, XWing: 0x647A };
Hpke.Kem = HpkeKem;
/** Whether this build offers `kem`. */
Hpke.kemAvailable = (kem) => fn.hpkeKemAvail(kem) === 1;
Hpke.keygenKem = (kem) => okp(fn.hpkeKeygenKem, kem);
Hpke.deriveKeyPairKem = (kem, ikm) => okp(fn.hpkeDeriveKem, kem, u8(ikm), u8(ikm).length);
/** Sender key schedule with a chosen KEM. PQ KEMs support base and psk modes. opts: { psk, pskId, skS }. */
Hpke.setupSKem = (kem, kdf, aead, mode, recipientPublic, info, opts = {}) => {
  const encBox = {};
  const h = oh(fn.hpkeSetupSKem, kem, kdf, aead, mode, u8(recipientPublic), u8(recipientPublic).length,
    u8(info), u8(info).length, optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId),
    optr(opts.skS), olen(opts.skS), encBox);
  return { enc: takeBuf(encBox), context: new HpkeContext(h) };
};
/** Receiver key schedule with a chosen KEM. opts: { psk, pskId, pkS }. */
Hpke.setupRKem = (kem, kdf, aead, mode, enc, recipientSecret, info, opts = {}) => {
  const h = oh(fn.hpkeSetupRKem, kem, kdf, aead, mode, u8(enc), u8(enc).length,
    u8(recipientSecret), u8(recipientSecret).length, u8(info), u8(info).length,
    optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId), optr(opts.pkS), olen(opts.pkS));
  return new HpkeContext(h);
};

/* Suite v2: the signature binds recipient, KEM ciphertext and AAD. */
const Suite2Id = Object.freeze({ xWingSig: 0x11, hybridSig: 0x12 });

/** The CIPHERBIRD_FEATURE_* bits that features() and featureBits() report. */
const EngineFeature = Object.freeze({
  classic: 1 << 0, blake3: 1 << 1, postQuantum: 1 << 2, openssl: 1 << 3, hybrid: 1 << 4,
  bls: 1 << 5, secp256k1: 1 << 6, p256: 1 << 7, stego: 1 << 8, mediaEntropy: 1 << 9,
  fips: 1 << 10, testHooks: 2 ** 31,
});
/** Seal to an X-Wing (or hybrid) KEM public key, signed by a hybridSigKeygen secret. */
function suite2Seal(plaintext, recipientKemPublic, signerSigSecret, aad = null, suite = Suite2Id.xWingSig) {
  return ob(fn.suite2Seal, u8(plaintext), u8(plaintext).length, u8(recipientKemPublic), u8(recipientKemPublic).length,
    u8(signerSigSecret), u8(signerSigSecret).length, optr(aad), olen(aad), suite);
}
/** Open an envelope; fails unless the signature over this recipient, ciphertext and aad verifies. */
function suite2Open(envelope, recipientKemSecret, recipientKemPublic, signerSigPublic, aad = null) {
  return ob(fn.suite2Open, u8(envelope), u8(envelope).length, u8(recipientKemSecret), u8(recipientKemSecret).length,
    u8(recipientKemPublic), u8(recipientKemPublic).length, u8(signerSigPublic), u8(signerSigPublic).length, optr(aad), olen(aad));
}
/** The suite id of a v2 envelope, or 0 when it is not one. */
function suite2SuiteOf(envelope) { return outCount(0, fn.suite2SuiteOf, u8(envelope), u8(envelope).length); }

/*
 * Session v2: the X-Wing forward-secret ratchet behind an authenticated
 * handshake. Identities are hybridSigKeygen pairs. Stateful; close() when done.
 */
class Session2 {
  constructor(handle) { this._h = handle; }
  /** Responder: publicKey is the signed prekey bundle to publish, secretKey the 32-byte X-Wing seed to keep. */
  static generatePrekey(responderSigSecret) {
    return okp(fn.sess2GenPrekey, u8(responderSigSecret), u8(responderSigSecret).length);
  }
  /** The X-Wing public key inside a bundle, after its signature verified against the responder identity. */
  static verifyPrekey(bundle, responderSigPublic) {
    return ob(fn.sess2VerifyPrekey, u8(bundle), u8(bundle).length, u8(responderSigPublic), u8(responderSigPublic).length);
  }
  /** The initiator identity a handshake claims, before verification. Look the expected identity up with it; never trust it. */
  static claimedInitiator(handshake) {
    return ob(fn.sess2Claimed, u8(handshake), u8(handshake).length);
  }
  /** Initiator: verify the bundle, key to it and sign the handshake with the initiator identity. */
  static initiate(bundle, responderSigPublic, initiatorSigPublic, initiatorSigSecret) {
    const h = oh(fn.sess2Initiate, u8(bundle), u8(bundle).length, u8(responderSigPublic), u8(responderSigPublic).length,
      u8(initiatorSigPublic), u8(initiatorSigPublic).length, u8(initiatorSigSecret), u8(initiatorSigSecret).length);
    return new Session2(h);
  }
  /** Responder: accept a handshake only from expectedInitiatorSigPublic. */
  static accept(handshake, bundle, prekeySecret, responderSigPublic, responderSigSecret, expectedInitiatorSigPublic) {
    const h = oh(fn.sess2Accept, u8(handshake), u8(handshake).length, u8(bundle), u8(bundle).length,
      u8(prekeySecret), u8(prekeySecret).length, u8(responderSigPublic), u8(responderSigPublic).length,
      u8(responderSigSecret), u8(responderSigSecret).length,
      u8(expectedInitiatorSigPublic), u8(expectedInitiatorSigPublic).length);
    return new Session2(h);
  }
  /** The handshake message to send to the responder (Session2.accept). Empty on a responder. */
  handshake() { return ob(fn.sess2Handshake, this._h); }
  encrypt(plaintext, aad = null) {
    return ob(fn.sess2Encrypt, this._h, u8(plaintext), u8(plaintext).length, optr(aad), olen(aad));
  }
  decrypt(message, aad = null) {
    return ob(fn.sess2Decrypt, this._h, u8(message), u8(message).length, optr(aad), olen(aad));
  }
  close() { if (this._h) { fn.sess2Free(this._h); this._h = null; } }
}

/*
 * A continuous entropy source fed by a live stream. Feed camera frames, audio
 * buffers or any bytes as they arrive; every chunk is assessed under the
 * policy and credited only when it passes, with the reason given when it does
 * not. generate() draws from an HMAC-DRBG seeded once minCreditedBits have
 * been earned and reseeded as more credit arrives; it throws until then.
 * close() when done.
 */
class LiveEntropy {
  constructor(handle) { this._h = handle; }
  /** Assess, mix and (when the policy allows) credit one chunk from logical source `sourceId`; chunks under 1024 bytes are mixed but never credited. */
  feed(chunk, sourceId = 0) {
    const r = ostruct(fn.liveFeed, this._h, u8(chunk), u8(chunk).length, sourceId);
    const reason = strOf(r.reason);
    fn.liveFeedReportFree(r);
    return {
      accepted: r.accepted === 1, creditedBits: r.credited_bits, creditedBitsTotal: r.credited_bits_total,
      ready: r.ready === 1, minEntropyPerByte: r.min_entropy_per_byte, longestRun: Number(r.longest_run),
      rctCutoff: Number(r.rct_cutoff), rctPassed: r.rct_passed === 1, aptPassed: r.apt_passed === 1,
      reason,
    };
  }
  /** Draw `n` bytes (at most 65536). Throws until the first seed is earned. */
  generate(n) { return ob(fn.liveGenerate, this._h, n); }
  /** Counters, credit and the last verdict. */
  status() {
    const s = ostruct(fn.liveStatus, this._h);
    const lastReason = strOf(s.last_reason);
    fn.liveStatusFree(s);
    return {
      chunksFed: Number(s.chunks_fed), chunksAccepted: Number(s.chunks_accepted), chunksRejected: Number(s.chunks_rejected),
      bytesFed: Number(s.bytes_fed), reseeds: Number(s.reseeds), creditedBitsTotal: s.credited_bits_total,
      creditedBitsSinceReseed: s.credited_bits_since_reseed, minCreditedBits: s.min_credited_bits, ready: s.ready === 1,
      lastMinEntropyPerByte: s.last_min_entropy_per_byte, lastLongestRun: Number(s.last_longest_run),
      lastRctCutoff: Number(s.last_rct_cutoff), lastReason,
    };
  }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.liveFree(this._h); this._h = null; } }
}
/** A LiveEntropy source under a policy: chunks below minBitsPerByte of min-entropy are not credited, nor, with requireRct, chunks that fail the repetition-count test; the generator seeds after minCreditedBits. */
function liveEntropy({ minBitsPerByte = 1.0, requireRct = true, minCreditedBits = 256 } = {}) {
  return new LiveEntropy(oh(fn.liveNew, minBitsPerByte, requireRct ? 1 : 0, minCreditedBits));
}
Rng.live = liveEntropy;

/** The full SP 800-90B verdict for a file with every number behind it and a one-line-per-signal summary. */
function assessFileHealthV2(path, maxBytes = 1 << 20, floorBitsPerByte = 1.0) {
  return healthReportOf(ostruct(fn.assessFileHealth2, path, maxBytes, floorBitsPerByte));
}
/** The calibrated health report as a plain object; frees the native report. */
function healthReportOf(r) {
  const summary = strOf(r.summary);
  fn.healthReport2Free(r);
  return {
    minEntropyPerByte: r.min_entropy_per_byte, mcvBitsPerByte: r.mcv_bits_per_byte, markovBitsPerByte: r.markov_bits_per_byte,
    floorBitsPerByte: r.floor_bits_per_byte, sampleBytes: Number(r.sample_bytes), longestRun: Number(r.longest_run),
    rctCutoff: Number(r.rct_cutoff), maxWindowCount: Number(r.max_window_count), aptCutoff: Number(r.apt_cutoff),
    aptWindow: Number(r.apt_window), rctPassed: r.rct_passed === 1, aptPassed: r.apt_passed === 1, summary,
    get healthy() { return this.rctPassed && this.aptPassed; },
  };
}
/** Harvest like entropyFromFile (or the deterministic variant) under a policy: the file is refused below minBitsPerByte of min-entropy (0 accepts any file) and, with requireRct, when it fails the repetition-count test. */
function entropyFromFileWithPolicy(path, { deterministic = false, minBitsPerByte = 1.0, requireRct = true } = {}) {
  return oh(fn.entFromFilePolicy, path, deterministic ? 1 : 0, minBitsPerByte, requireRct ? 1 : 0);
}

/*
 * Keyring hardware slots: a platform key module (Secure Enclave, Android
 * Keystore, a TPM, an HSM) wraps the slot's 32-byte factor; the keyring never
 * sees the module key. Add: keyringAddHardwareSlot returns the factor for the
 * module to wrap, keyringSetHardwareBlob stores the wrapped result. Unlock:
 * keyringHardwareSlot gives the blob back, the module unwraps it, and
 * keyringUnlockWithHardware takes the factor. Envelopes with a hardware slot
 * carry version 2.
 */
const KeyringSlotType = Object.freeze({ passphrase: 0, device: 1, hardware: 2 });
function keyringAddHardwareSlot(kr, keyId) { return ob(fn.krAddHw, kr, u8(keyId), u8(keyId).length); }
function keyringSetHardwareBlob(kr, index, blob) { return verdict(fn.krSetHwBlob(kr, index, u8(blob), u8(blob).length)); }
/** Slot type at `index`: 0 passphrase, 1 device, 2 hardware; -1 for a bad index. */
function keyringSlotType(kr, index) { return outCount(-1, fn.krSlotType, kr, index); }
/** Key id and module-wrapped factor of the hardware slot at `index`. */
function keyringHardwareSlot(kr, index) {
  const outId = {}; const outBlob = {};
  check(fn.krHwSlot(kr, index, outId, outBlob));
  return { keyId: takeBuf(outId), blob: takeBuf(outBlob) };
}
function keyringUnlockWithHardware(kr, index, factor) { return ob(fn.krUnlockHw, kr, index, u8(factor), u8(factor).length); }

/*
 * FIPS profile: everything here runs inside the OpenSSL FIPS Provider when the
 * engine was built with CIPHERBIRD_PROFILE=fips; otherwise Fips.available() is
 * false and every call throws.
 */
const FipsHash = Object.freeze({ Sha256: 0, Sha384: 1, Sha512: 2, Sha3_256: 3 });

/** A key envelope ("FKR1"): a 32-byte master secret wrapped by up to 16 passphrase (PBKDF2-SHA256) or key-factor (HKDF-SHA256) slots under AES-256-GCM. Adding a slot needs an unlocked envelope. close() when done. */
class FipsEnvelope {
  constructor(handle) { this._h = handle; }
  /** Add a passphrase slot; iterations at least 1000. */
  addPassphraseSlot(passphrase, iterations = 600000) {
    check(fn.fipsEnvAddPw(this._h, u8(passphrase), u8(passphrase).length, iterations));
  }
  /** Add a key-factor slot; factor at least 32 bytes. */
  addKeySlot(factor) { check(fn.fipsEnvAddKey(this._h, u8(factor), u8(factor).length)); }
  unlockWithPassphrase(passphrase) { return ob(fn.fipsEnvUnlockPw, this._h, u8(passphrase), u8(passphrase).length); }
  unlockWithKey(factor) { return ob(fn.fipsEnvUnlockKey, this._h, u8(factor), u8(factor).length); }
  removeSlot(index) { check(fn.fipsEnvRemove(this._h, index)); }
  get slotCount() { return Number(fn.fipsEnvCount(this._h)); }
  /** The "FKR1" blob to store. */
  serialise() { return ob(fn.fipsEnvSer, this._h); }
  close() { if (this._h) { fn.fipsEnvFree(this._h); this._h = null; } }
}

const Fips = {
  Hash: FipsHash,
  /** Whether the loaded engine is the fips profile. */
  available: () => fn.fipsAvailable() === 1,
  /** Load the validated module from moduleDir with the OpenSSL config at configFile, run its self tests and enter approved mode. Null falls back to CIPHERBIRD_FIPS_MODULE_DIR and CIPHERBIRD_FIPS_CONFIG. */
  init({ moduleDir = null, configFile = null } = {}) { check(fn.fipsInit(moduleDir, configFile)); },
  /** The provider state in this process; nothing loaded outside the fips profile. */
  status() {
    const s = {};
    const rc = fn.fipsStatus(s);
    if (rc === Status.unavailable) {
      return { loaded: false, selfTestsPassed: false, approvedMode: false, providerName: '', providerVersion: '', moduleDirectory: '', configFile: '' };
    }
    check(rc);
    const out = {
      loaded: s.loaded === 1, selfTestsPassed: s.self_tests_passed === 1, approvedMode: s.approved_mode === 1,
      providerName: strOf(s.provider_name), providerVersion: strOf(s.provider_version),
      moduleDirectory: strOf(s.module_directory), configFile: strOf(s.config_file),
    };
    fn.fipsStatusFree(s);
    return out;
  },
  digest: (hash, data) => ob(fn.fipsDigest, hash, u8(data), u8(data).length),
  /** HMAC of data under key (at least 14 bytes). */
  hmac: (hash, key, data) => ob(fn.fipsHmac, hash, u8(key), u8(key).length, u8(data), u8(data).length),
  /** Constant-time HMAC check. */
  hmacVerify: (hash, key, data, tag) => verdict(fn.fipsHmacVerify(hash, u8(key), u8(key).length, u8(data), u8(data).length, u8(tag), u8(tag).length)),
  /** HKDF extract-and-expand (SP 800-56C r2). */
  hkdf: (hash, ikm, outLen = 32, { salt = null, info = null } = {}) =>
    ob(fn.fipsHkdf, hash, u8(ikm), u8(ikm).length, optr(salt), olen(salt), optr(info), olen(info), outLen),
  /** PBKDF2 (SP 800-132): salt at least 16 bytes, iterations at least 1000, output at least 14 bytes. */
  pbkdf2: (hash, password, salt, { iterations = 600000, outLen = 32 } = {}) =>
    ob(fn.fipsPbkdf2, hash, u8(password), u8(password).length, u8(salt), u8(salt).length, iterations, outLen),
  /** Bytes from the module's CTR_DRBG. */
  random: (n) => ob(fn.fipsRandom, n),
  /** AES-256-GCM with the IV built inside the module: wire = iv(12) | ciphertext | tag(16). */
  aesGcmEncrypt: (key, plaintext, aad = null) =>
    ob(fn.fipsAesGcmEnc, u8(key), u8(key).length, u8(plaintext), u8(plaintext).length, optr(aad), olen(aad)),
  /** Decrypt a wire blob; any failure is "authentication failed". */
  aesGcmDecrypt: (key, wire, aad = null) =>
    ob(fn.fipsAesGcmDec, u8(key), u8(key).length, u8(wire), u8(wire).length, optr(aad), olen(aad)),
  /** P-256: public key 65 bytes uncompressed, private key 32 bytes. */
  p256Keygen: () => okp(fn.fipsP256Keygen),
  /** ECDH shared secret (32 bytes). */
  p256Ecdh: (privateKey, peerPublic) => ob(fn.fipsP256Ecdh, u8(privateKey), u8(privateKey).length, u8(peerPublic), u8(peerPublic).length),
  /** ECDSA with SHA-256, DER signature. */
  p256Sign: (privateKey, message) => ob(fn.fipsP256Sign, u8(privateKey), u8(privateKey).length, u8(message), u8(message).length),
  p256Verify: (publicKey, message, signature) =>
    verdict(fn.fipsP256Verify(u8(publicKey), u8(publicKey).length, u8(message), u8(message).length, u8(signature), u8(signature).length)),
  /** The public point of a private scalar, computed by libcrypto outside the module boundary. */
  p256PublicKey: (privateKey) => ob(fn.fipsP256Pub, u8(privateKey), u8(privateKey).length),
  /** One-shot HPKE base mode, DHKEM(P-256) + HKDF-SHA256 + AES-256-GCM. Returns { enc, ciphertext }. */
  hpkeP256Seal(recipientPublic, plaintext, { info = null, aad = null } = {}) {
    const encBox = {};
    const ciphertext = ob(fn.fipsHpkeSeal, u8(recipientPublic), u8(recipientPublic).length, optr(info), olen(info),
      optr(aad), olen(aad), u8(plaintext), u8(plaintext).length, encBox);
    return { enc: takeBuf(encBox), ciphertext };
  },
  hpkeP256Open: (enc, recipientSecret, recipientPublic, ciphertext, { info = null, aad = null } = {}) =>
    ob(fn.fipsHpkeOpen, u8(enc), u8(enc).length, u8(recipientSecret), u8(recipientSecret).length,
      u8(recipientPublic), u8(recipientPublic).length, optr(info), olen(info), optr(aad), olen(aad), u8(ciphertext), u8(ciphertext).length),
  /** A fresh envelope with a module-generated master secret and no slots. */
  envelopeCreate() { return new FipsEnvelope(oh(fn.fipsEnvCreate)); },
  /** A stored envelope; unlock it before adding slots. */
  envelopeDeserialise(blob) {
    return new FipsEnvelope(oh(fn.fipsEnvDeser, u8(blob), u8(blob).length));
  },
};


/*
 * Tokens: PASETO v4.local (the PASETO specification, byte for byte) and the
 * cb1 tokens, CipherBird's own: cb1.local is v4.local with BLAKE3 in place
 * of BLAKE2b, cb1.public is v4.public with the Ed25519 + ML-DSA-65 hybrid
 * signature in place of Ed25519. Tokens are ASCII strings; messages, footers
 * and implicit assertions are bytes. Every token-dependent failure throws
 * one "invalid token" error, so a caller cannot be used as an oracle.
 */
const TokenStatus = Object.freeze({ ok: 0, invalid: -1, argument: -2, internal: -3, unavailable: -4, format: -5 });
const TOKEN_ENGINE_STATUS = Object.freeze({
  [TokenStatus.invalid]: Status.verify, [TokenStatus.argument]: Status.argument, [TokenStatus.internal]: Status.internal,
  [TokenStatus.unavailable]: Status.unavailable, [TokenStatus.format]: Status.argument,
});
/* The token error of a TokenStatus, with the engine status that stands behind it. */
function tokenError(rc, what, status = TOKEN_ENGINE_STATUS[rc]) {
  if (rc === TokenStatus.invalid) return decorate(new Error(`cipherbird: invalid ${what} token`), status);
  if (rc === TokenStatus.argument) return decorate(new RangeError(`cipherbird: ${what} argument out of range`), status);
  if (rc === TokenStatus.unavailable) return decorate(new Error(`cipherbird: ${what} is not available in this build profile`), status);
  if (rc === TokenStatus.format) return decorate(new Error(`cipherbird: unknown token format ${what}`), status);
  return decorate(new Error(`cipherbird: ${what} backend failure`), status);
}
/*
 * The token error of a failed engine status, read right after the call. The
 * token messages stay fixed so a caller cannot be used as an oracle; the
 * engine's own text only tells an unknown format from a bad argument, both
 * CIPHERBIRD_E_ARGUMENT.
 */
function tokenFailure(status, what) {
  const message = fn.lastError();
  let rc = TokenStatus.internal;
  if (status === Status.verify || status === Status.format) rc = TokenStatus.invalid;
  if (status === Status.argument || status === Status.limit) rc = /unknown format/.test(message) ? TokenStatus.format : TokenStatus.argument;
  if (status === Status.unavailable) rc = TokenStatus.unavailable;
  return tokenError(rc, what, status);
}
/* A token size query: 0 for an unknown or unavailable format or a length out of range, as before ABI v4. */
function tokenSize(f, ...args) {
  const o = [0];
  const rc = f(...args, o);
  if (rc === Status.ok) return Number(o[0]);
  if (rc === Status.argument || rc === Status.unavailable || rc === Status.limit) return 0;
  throw tokenFailure(rc, String(args[0]));
}
function sealToken(lenFn, encFn, what, key, msg, footer, implicit) {
  const n = Number(lenFn(olen(msg), olen(footer)));
  if (n === 0) throw tokenError(TokenStatus.argument, what);
  const out = Buffer.alloc(n);
  const outLen = [0];
  const rc = encFn(out, n, outLen, u8(key), u8(key).length, optr(msg), olen(msg), optr(footer), olen(footer), optr(implicit), olen(implicit));
  if (rc !== Status.ok) throw tokenFailure(rc, what);
  return out.subarray(0, Number(outLen[0])).toString('latin1');
}
function openToken(capFn, decFn, what, token, key, footer, implicit) {
  const t = Buffer.from(String(token), 'latin1');
  const cap = Number(capFn(t.length));
  if (cap === 0) throw tokenError(TokenStatus.invalid, what);
  const out = Buffer.alloc(cap);
  const outLen = [0];
  const rc = decFn(out, cap, outLen, t, t.length, u8(key), u8(key).length, optr(footer), olen(footer), optr(implicit), olen(implicit));
  if (rc !== Status.ok) { const err = tokenFailure(rc, what); out.fill(0); throw err; }
  return Buffer.from(out.subarray(0, Number(outLen[0])));
}

/** PASETO v4.local, conformant to the PASETO v4 specification. */
const Paseto = {
  V4_LOCAL_KEY_BYTES: 32,
  v4LocalEncryptLen: (msgLen, footerLen = 0) => Number(fn.pasetoEncLen(msgLen, footerLen)),
  v4LocalDecryptCap: (tokenLen) => Number(fn.pasetoDecCap(tokenLen)),
  /** Seal a message under a 32-byte key with a fresh nonce; the footer travels in clear and is authenticated, the implicit assertion is authenticated but never stored. */
  v4LocalEncrypt: (key, message, footer = null, implicit = null) => sealToken(fn.pasetoEncLen, fn.pasetoEnc, 'PASETO v4.local', key, message, footer, implicit),
  /** Open a token; expectedFooter and implicit must match exactly, and the tag is checked in constant time before anything is decrypted. */
  v4LocalDecrypt: (token, key, expectedFooter = null, implicit = null) => openToken(fn.pasetoDecCap, fn.pasetoDec, 'PASETO v4.local', token, key, expectedFooter, implicit),
};

/** CipherBird tokens, version 1: the PASETO v4 shape on this library's primitives. */
const Cb1 = {
  LOCAL_KEY_BYTES: 32, PUBLIC_KEY_BYTES: 1984, SECRET_KEY_BYTES: 4096, SIGNATURE_BYTES: 3373,
  localEncryptLen: (msgLen, footerLen = 0) => Number(fn.cb1LocalEncLen(msgLen, footerLen)),
  localDecryptCap: (tokenLen) => Number(fn.cb1LocalDecCap(tokenLen)),
  /** cb1.local: v4.local with BLAKE3; a 32-byte key. */
  localEncrypt: (key, message, footer = null, implicit = null) => sealToken(fn.cb1LocalEncLen, fn.cb1LocalEnc, 'cb1.local', key, message, footer, implicit),
  localDecrypt: (token, key, expectedFooter = null, implicit = null) => openToken(fn.cb1LocalDecCap, fn.cb1LocalDec, 'cb1.local', token, key, expectedFooter, implicit),
  publicSignLen: (msgLen, footerLen = 0) => Number(fn.cb1PubSignLen(msgLen, footerLen)),
  publicVerifyCap: (tokenLen) => Number(fn.cb1PubVerifyCap(tokenLen)),
  /** cb1.public: v4.public with the Ed25519 + ML-DSA-65 hybrid signature; keys from hybridSigKeygen. */
  publicSign: (secretKey, message, footer = null, implicit = null) => sealToken(fn.cb1PubSignLen, fn.cb1PubSign, 'cb1.public', secretKey, message, footer, implicit),
  publicVerify: (token, publicKey, expectedFooter = null, implicit = null) => openToken(fn.cb1PubVerifyCap, fn.cb1PubVerify, 'cb1.public', token, publicKey, expectedFooter, implicit),
};

/*
 * The generic token API (docs/TOKEN_API.md): a format is named by its token
 * header without the trailing dot ("v4.local", "cb1.local", "cb1.public");
 * a ".local" format encrypts under a shared key, a ".public" format signs
 * with the secret half of a pair and verifies with the public half. The
 * caller always names the format it expects: a token whose header differs
 * is invalid before the key is touched. Paseto and Cb1 above are these
 * calls with the format fixed.
 */
const tokenText = (token) => Buffer.from(String(token), 'latin1');
const Tokens = {
  /** Every format the engine knows, available or not: {format, purpose, standard, key_bytes, public_key_bytes, secret_key_bytes, signature_bytes, max_input_bytes, available}. */
  formats() {
    const need = [0];
    const rc = fn.tokenFormats(null, 0, need);
    if (rc !== Status.buffer) throw tokenFailure(rc === Status.ok ? Status.internal : rc, 'token table');
    const out = Buffer.alloc(Number(need[0]));
    const len = [0];
    const got = fn.tokenFormats(out, out.length, len);
    if (got !== Status.ok) throw tokenFailure(got, 'token table');
    return JSON.parse(out.subarray(0, Number(len[0])).toString('utf8'));
  },
  /** Exact token length for a payload and footer; 0 for an unknown or unavailable format or a length out of range. */
  issueLen: (format, payloadLen, footerLen = 0) => tokenSize(fn.tokenIssueLen, String(format), payloadLen, footerLen),
  /** Output capacity accept needs for a token of tokenLen bytes; 0 for an unknown or unavailable format or a length no valid token has. */
  acceptCap: (format, tokenLen) => tokenSize(fn.tokenAcceptCap, String(format), tokenLen),
  /** A fresh key: {secretKey, publicKey} with publicKey null for a local format. */
  keygen(format) {
    const secret = Buffer.alloc(4096), pub = Buffer.alloc(1984);
    const a = [0], b = [0];
    const rc = fn.tokenKeygen(String(format), secret, secret.length, a, pub, pub.length, b);
    if (rc !== Status.ok) { const err = tokenFailure(rc, String(format)); secret.fill(0); throw err; }
    const secretKey = Buffer.from(secret.subarray(0, Number(a[0])));
    secret.fill(0);
    const publicKey = Number(b[0]) ? Buffer.from(pub.subarray(0, Number(b[0]))) : null;
    return { secretKey, publicKey };
  },
  /** Issue a token: encrypt payload under key (local) or sign it with key, the secret half (public). The footer travels in clear and is authenticated; implicit is authenticated but never stored. */
  issue(format, key, payload, footer = null, implicit = null) {
    const what = String(format);
    const n = Tokens.issueLen(what, olen(payload), olen(footer));
    const out = Buffer.alloc(n === 0 ? 1 : n);
    const outLen = [0];
    const rc = fn.tokenIssue(what, out, n, outLen, u8(key), u8(key).length, optr(payload), olen(payload), optr(footer), olen(footer), optr(implicit), olen(implicit));
    if (rc !== Status.ok) throw tokenFailure(rc, what);
    if (n === 0) throw tokenError(TokenStatus.internal, what);
    return out.subarray(0, Number(outLen[0])).toString('latin1');
  },
  /** Accept a token of the named format: decrypt under key (local) or verify with key, the public half (public), and return the payload. Every token-dependent failure, a different header included, throws one invalid error. */
  accept(format, token, key, expectedFooter = null, implicit = null) {
    const what = String(format);
    const t = tokenText(token);
    const cap = Tokens.acceptCap(what, t.length);
    const out = Buffer.alloc(cap);
    const outLen = [0];
    const rc = fn.tokenAccept(what, cap ? out : null, cap, outLen, t, t.length, u8(key), u8(key).length, optr(expectedFooter), olen(expectedFooter), optr(implicit), olen(implicit));
    if (rc !== Status.ok) { const err = tokenFailure(rc, what); out.fill(0); throw err; }
    if (cap === 0) throw tokenError(TokenStatus.invalid, what);
    return Buffer.from(out.subarray(0, Number(outLen[0])));
  },
  /** The header of a token as a format name, UNVERIFIED; '' when the text has no header of the known shape. Nothing it says is trusted until accept succeeds with that format. */
  peekFormat(token) {
    const t = tokenText(token);
    if (t.length === 0) return '';
    const need = [0];
    const rc = fn.tokenPeekFormat(t, t.length, null, 0, need);
    if (rc === Status.format) return '';
    if (rc !== Status.buffer) throw tokenFailure(rc === Status.ok ? Status.internal : rc, 'token');
    const out = Buffer.alloc(Number(need[0]));
    const len = [0];
    const got = fn.tokenPeekFormat(t, t.length, out, out.length, len);
    if (got !== Status.ok) throw tokenFailure(got, 'token');
    return out.subarray(0, Number(len[0])).toString('latin1');
  },
  /** The decoded footer of a token, UNVERIFIED, for choosing a key by its id; null when the token has no footer. The footer accept compares is the caller's expectedFooter, never this one. */
  peekFooter(token) {
    const t = tokenText(token);
    const out = Buffer.alloc(t.length);
    const outLen = [0];
    const rc = fn.tokenPeekFooter(t, t.length, t.length ? out : null, t.length, outLen);
    if (rc !== Status.ok) throw tokenFailure(rc, 'token');
    return Number(outLen[0]) ? Buffer.from(out.subarray(0, Number(outLen[0]))) : null;
  },
};

/* P-256 helpers: a key pair the engine could not make means the build has no P-256; the PKCS#8 importers return secret key (32) || public key (65). */
function p256Pair(pair) {
  if (!pair.secretKey || pair.secretKey.length !== 32) throw new Error('cipherbird: P-256 is not available in this build');
  return pair;
}
function p256Split(both) {
  const pair = { secretKey: Buffer.from(both.subarray(0, 32)), publicKey: Buffer.from(both.subarray(32)) };
  both.fill(0);
  return pair;
}

/** BLAKE2b computed natively at outLen bytes (1 to 64), unkeyed or with a 16 to 64 byte key. */
function blake2bKeyed(msg, key = null, outLen = 32) {
  return ob(fn.blake2bKeyed, optr(msg), olen(msg), optr(key), olen(key), outLen);
}
/** blake2bKeyed written into `out`, whose length selects the digest length; returns `out`. */
function blake2bKeyedInto(out, msg, key = null) {
  const rc = fn.blake2bKeyedInto(out, out.length, optr(msg), olen(msg), optr(key), olen(key));
  if (rc !== Status.ok) throw tokenFailure(rc, 'BLAKE2b');
  return out;
}

/* zstd decompression: bounded output, one frame or several, and the refusals of ZstdRefusal. */
const ZstdRefusal = Object.freeze({
  malformed: -2, tooLarge: -3, noContentSize: -4, trailingData: -5, frameCount: -6, dictionary: -7,
});
const ZstdFlags = Object.freeze({ oneFrame: 1, requireContentSize: 2 });
/*
 * The ZstdRefusal of a failed status. ABI v4 folds the four malformed-input
 * refusals into CIPHERBIRD_E_FORMAT; the engine's message names which one.
 */
function zstdRefusalOf(status, message) {
  if (status === Status.limit) return 'tooLarge';
  if (status === Status.unavailable) return 'dictionary';
  if (status !== Status.format) return null;
  if (/data follows the last frame/.test(message)) return 'trailingData';
  if (/not exactly one zstd frame/.test(message)) return 'frameCount';
  if (/declares no content size/.test(message)) return 'noContentSize';
  return 'malformed';
}
/**
 * A zstd input the engine refused or could not decompress: `status` and
 * `statusName` as on every CipherBirdError, `refusal` a key of ZstdRefusal
 * (null for an argument or memory failure) and `code` the 1.x return code
 * (-1 for a bad argument, -8 for an internal failure).
 */
class ZstdError extends CipherBirdError {
  constructor(status, message, name) {
    const refusal = zstdRefusalOf(status, message);
    super(status, refusal ? `cipherbird: zstd input refused: ${refusal} (${message})` : message, name);
    this.name = 'ZstdError';
    this.code = refusal ? ZstdRefusal[refusal] : (status === Status.argument ? -1 : -8);
    this.refusal = refusal;
  }
}
/**
 * Decompresses `src`, zstd frames (RFC 8878), into at most `maxOutput` bytes. With `oneFrame` it must be
 * exactly one zstd frame; with `requireContentSize` every frame must declare its size. Throws ZstdError.
 */
function zstdDecompress(src, maxOutput, { oneFrame = false, requireContentSize = false } = {}) {
  if (!Number.isSafeInteger(maxOutput) || maxOutput < 0) throw new RangeError('cipherbird: zstd maxOutput must be a non-negative integer');
  const flags = (oneFrame ? ZstdFlags.oneFrame : 0) | (requireContentSize ? ZstdFlags.requireContentSize : 0);
  const box = {};
  const rc = fn.zstd(optr(src), olen(src), maxOutput, flags, box);
  if (rc !== Status.ok) throw new ZstdError(rc, fn.lastError(), fn.statusName(rc));
  return takeBuf(box);
}

module.exports = {
  wipe, Secret,
  zstdDecompress, ZstdError, ZstdRefusal, ZstdFlags,
  SealedTier, KdfPreset, Identity, sealedInspect, sealedAddressedTo, Session, Frost, Hpke, Ecvrf, Bbs, Oprf, Opaque,
  Rng, Drbg, Fortuna, StegoAdvanced, Composed, FecScheme, MediaFormat, assessFileHealth,
  Blake3Hasher, blake3Hasher, Noise, noise,
  SecurityProfile, ProtectionLayer, CascadeLayer, XChaCha20Layer, Aes256GcmLayer, CommittingLayer, MolecularLayer,
  KeySource, RawKeySource, PassphraseKeySource, KeyFileSource, KeyBytesSource,
  SignatureScheme, Ed25519Signature, HybridSignature, SignatureAlgorithm, Recipe,
  /** Start a Recipe at the given profile's settings. */
  recipe(profile = SecurityProfile.balanced) { return new Recipe(module.exports, profile); },
  /** A Recipe using the strongest option at every choice. */
  maximumSecurity() { return new Recipe(module.exports, SecurityProfile.maximum); },
  preload,
  _warm,
  init() { check(fn.init()); },
  /** The CIPHERBIRD_* status codes; a failed call throws a CipherBirdError whose `status` is one of them. */
  Status, CipherBirdError,
  /** The CIPHERBIRD_* name of a status, such as 'CIPHERBIRD_E_VERIFY'. */
  statusName,
  version: () => fn.version(),
  /** The path of the engine this package loads: CIPHERBIRD_LIBRARY, else the bundled one. */
  libraryPath: resolveLibPath,
  /** The engine's C ABI version: major in the high 16 bits, minor in the low 16. */
  abiVersion: () => fn.abiVersion(),
  /** The C ABI major version this package requires; the engine refuses to load under any other. */
  ABI_MAJOR,
  /** The raw CIPHERBIRD_FEATURE_* bits of the engine. */
  featureBits: () => fn.features() >>> 0,
  /** The names of the EngineFeature families the engine was built with. */
  features: () => {
    const bits = fn.features() >>> 0;
    return Object.keys(EngineFeature).filter((k) => ((bits & EngineFeature[k]) >>> 0) !== 0);
  },
  randomBytes: (n) => ob(fn.random, n),
  trueRandomBytes: (n) => ob(fn.trueRandom, n),
  trueRandomAvailable: () => fn.trueRandomAvailable() === 1,

  sha256: (m) => ob(fn.sha256, u8(m), u8(m).length),
  sha512: (m) => ob(fn.sha512, u8(m), u8(m).length),
  blake2b: (m, key = null) => ob(fn.blake2b, u8(m), u8(m).length, key ? u8(key) : null, key ? u8(key).length : 0),
  blake3: (m, len = 32) => ob(fn.blake3, u8(m), u8(m).length, len),
  hmacSha256: (m, key) => ob(fn.hmac256, u8(m), u8(m).length, u8(key), u8(key).length),
  hmacSha256Verify: (m, mac, key) => verdict(fn.hmac256v(u8(m), u8(m).length, u8(mac), u8(mac).length, u8(key), u8(key).length)),
  argon2idHashStr: (pw, ops = 2, mem = 67108864) => withPassword(pw, (z) => ob(fn.argonHashZ, z, ops, mem).toString('latin1').replace(/\0+$/, '')),
  argon2idVerifyStr: (pw, phc) => withPassword(pw, (z) => verdict(fn.argonVerifyZ(z, phc))),

  symKeygen: () => ob(fn.symKeygen),
  xchacha20Encrypt: (pt, key, aad = null) => ob(fn.xEnc, u8(pt), u8(pt).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  xchacha20Decrypt: (ct, key, aad = null) => ob(fn.xDec, u8(ct), u8(ct).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  aes256gcmAvailable: () => fn.aesAvail() === 1,
  aes256gcmEncrypt: (pt, key, aad = null) => ob(fn.aesEnc, u8(pt), u8(pt).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  aes256gcmDecrypt: (ct, key, aad = null) => ob(fn.aesDec, u8(ct), u8(ct).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),

  ed25519Keygen: () => okp(fn.edKeygen),
  ed25519Sign: (m, sk) => ob(fn.edSign, u8(m), u8(m).length, u8(sk), u8(sk).length),
  ed25519Verify: (m, sig, pk) => verdict(fn.edVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length)),
  x25519Keygen: () => okp(fn.xKeygen),
  x25519SharedSecret: (sk, pk) => ob(fn.xShared, u8(sk), u8(sk).length, u8(pk), u8(pk).length),

  /* Post-quantum */
  mlKemKeygen: (level = 1) => okp(fn.kemKeygen, level),
  mlKemEncapsulate(pk, level = 1) {
    return kemOut(fn.kemEncaps, u8(pk), u8(pk).length, level);
  },
  mlKemDecapsulate: (ct, sk, level = 1) => ob(fn.kemDecaps, u8(ct), u8(ct).length, u8(sk), u8(sk).length, level),

  /* Hybrid X25519 + ML-KEM-768 */
  hybridKemKeygen: () => okp(fn.hyKeygen),
  hybridKemEncapsulate(pk) {
    return kemOut(fn.hyEncaps, u8(pk), u8(pk).length);
  },
  hybridKemDecapsulate: (ct, sk) => ob(fn.hyDecaps, u8(ct), u8(ct).length, u8(sk), u8(sk).length),

  /* X25519 + sntrup761 hybrid KEM (defense-in-diversity; NTRU Prime family). */
  sntrupX25519Keygen: () => okp(fn.snKeygen),
  sntrupX25519Encapsulate(pk) {
    return kemOut(fn.snEncaps, u8(pk), u8(pk).length);
  },
  sntrupX25519Decapsulate: (ct, sk) => ob(fn.snDecaps, u8(ct), u8(ct).length, u8(sk), u8(sk).length),

  blsKeygen: () => okp(fn.blsKeygen),
  blsSign: (m, sk) => ob(fn.blsSign, u8(m), u8(m).length, u8(sk), u8(sk).length),
  blsVerify: (m, sig, pk) => verdict(fn.blsVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length)),

  /* Keyring */
  keyringCreate: () => oh(fn.krCreate),
  keyringAddDeviceSlot: (kr, factor) => verdict(fn.krAddDev(kr, u8(factor), u8(factor).length)),
  keyringAddPassphraseSlot: (kr, pw, kdf = 0) => withPassword(pw, (z) => verdict(fn.krAddPwZ(kr, z, kdf))),
  keyringSlotCount: (kr) => Number(fn.krCount(kr)),
  keyringSerialise: (kr) => ob(fn.krSer, kr),
  keyringDeserialise: (blob) => oh(fn.krDeser, u8(blob), u8(blob).length),
  keyringUnlockWithDevice: (kr, factor) => ob(fn.krUnlockDev, kr, u8(factor), u8(factor).length),
  keyringUnlockWithPassphrase: (kr, pw) => withPassword(pw, (z) => ob(fn.krUnlockPwZ, kr, z)),
  keyringRemoveSlot: (kr, index) => verdict(fn.krRemove(kr, index)),
  keyringFree: (kr) => fn.krFree(kr),

  /* Hash / KDF extras */
  blake3Keyed: (m, key, len = 32) => ob(fn.blake3Keyed, u8(m), u8(m).length, u8(key), u8(key).length, len),
  blake3DeriveKey: (ctx, ikm, len = 32) => ob(fn.blake3Derive, ctx, u8(ikm), u8(ikm).length, len),
  hmacSha512: (m, key) => ob(fn.hmac512, u8(m), u8(m).length, u8(key), u8(key).length),
  hmacSha512Verify: (m, mac, key) => verdict(fn.hmac512v(u8(m), u8(m).length, u8(mac), u8(mac).length, u8(key), u8(key).length)),
  /** One-shot HKDF: extract + expand to `outLen` bytes. */
  hkdfDerive: (ikm, { salt = null, info = null, outLen = 32 } = {}) =>
    ob(fn.hkdf, u8(ikm), u8(ikm).length, salt ? u8(salt) : null, salt ? u8(salt).length : 0,
                    info ? u8(info) : null, info ? u8(info).length : 0, outLen),
  hkdfExtract: (ikm, salt = null) => ob(fn.hkdfExtract, salt ? u8(salt) : null, salt ? u8(salt).length : 0, u8(ikm), u8(ikm).length),
  hkdfExpand: (prk, info = null, len = 32) => ob(fn.hkdfExpand, u8(prk), u8(prk).length, info ? u8(info) : null, info ? u8(info).length : 0, len),
  argon2idDerive: (pw, salt, keyLen = 32, ops = 2, mem = 67108864) => withPassword(pw, (z) => ob(fn.argonDeriveZ, z, u8(salt), u8(salt).length, keyLen, ops, mem)),

  /* Committing AEAD + streaming */
  committingEncrypt: (pt, key, aad = null) => ob(fn.cmtEnc, u8(pt), u8(pt).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  committingDecrypt: (ct, key, aad = null) => ob(fn.cmtDec, u8(ct), u8(ct).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  streamEncryptorCreate: (key) => oh(fn.streamEncCreate, u8(key)),
  streamEncHeader: (h) => ob(fn.streamEncHeader, h),
  streamEncPush: (h, pt, tag = 0) => ob(fn.streamEncPush, h, u8(pt), u8(pt).length, tag),
  streamEncFree: (h) => fn.streamEncFree(h),
  streamDecryptorCreate: (key, hdr) => oh(fn.streamDecCreate, u8(key), u8(hdr)),
  streamDecPull(h, ct) { const tag = Buffer.alloc(1); const out = ob(fn.streamDecPull, h, u8(ct), u8(ct).length, tag); return { plaintext: out, tag: tag[0] }; },
  streamDecFree: (h) => fn.streamDecFree(h),

  /* Asymmetric extras */
  ed25519KeygenFromSeed: (seed) => okp(fn.edKeygenSeed, u8(seed), u8(seed).length),
  secureEqual: (a, c) => verdict(fn.secureEqual(u8(a), u8(a).length, u8(c), u8(c).length)),

  /* Post-quantum: SLH-DSA (level 0/1/2 = 128/192/256; hashFamily 0=SHA2,1=SHAKE) + hybrid sig */
  slhDsaKeygen: (level = 0, hashFamily = 0) => okp(fn.slhKeygen, level, hashFamily),
  slhDsaSign: (m, sk, level = 0, hashFamily = 0) => ob(fn.slhSign, u8(m), u8(m).length, u8(sk), u8(sk).length, level, hashFamily),
  slhDsaVerify: (m, sig, pk, level = 0, hashFamily = 0) => verdict(fn.slhVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length, level, hashFamily)),
  hybridSigKeygen: () => okp(fn.hsKeygen),
  hybridSigSign: (m, sk) => ob(fn.hsSign, u8(m), u8(m).length, u8(sk), u8(sk).length),
  hybridSigVerify: (m, sig, pk) => verdict(fn.hsVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length)),

  /* BLS extras */
  blsKeygenFromIkm(ikm) {
    const m = seedOfLength(ikm, (n) => n >= 32, 'BLS keygen IKM must be at least 32 bytes');
    return requiredKp(okp(fn.blsKeygenIkm, m, m.length), 'BLS');
  },
  blsAggregate(sigs) { const arr = sigs.map(u8); return ob(fn.blsAgg, arr, arr.map((s) => s.length), arr.length); },
  blsAggregateVerify(msgs, pks, agg) { const m = msgs.map(u8), p = pks.map(u8); return verdict(fn.blsAggVerify(m, m.map((x) => x.length), p, p.map((x) => x.length), m.length, u8(agg), u8(agg).length)); },

  /* Vault + packet serialisation */
  vaultCreate: (masterKey, kdf = 0) => oh(fn.vCreate, u8(masterKey), u8(masterKey).length, kdf),
  vaultFromEntropy: (h, kdf = 0) => oh(fn.vFromEntropy, h, kdf),
  vaultPublicKey: (v) => ob(fn.vPubKey, v),
  vaultSeal: (v, pt, aad = '') => pktFrom(ostruct(fn.vSeal, v, u8(pt), u8(pt).length, aad)),
  vaultOpen: (v, pkt, aad = '') => ob(fn.vOpen, v, pktTo(pkt), aad),
  vaultSealBoosted: (v, pt, aad, boost) => pktFrom(ostruct(fn.vSealBoost, v, u8(pt), u8(pt).length, aad, boost)),
  vaultOpenBoosted: (v, pkt, aad, boost) => ob(fn.vOpenBoost, v, pktTo(pkt), aad, boost),
  vaultFree: (v) => fn.vFree(v),
  packetSerialise: (pkt) => ob(fn.pktSer, pktTo(pkt)),
  packetDeserialise: (data) => pktFrom(ostruct(fn.pktDeser, u8(data), u8(data).length)),

  /* Asymmetric vault */
  asymBundleGenerate: () => bundle(ostruct(fn.asymBundleGen)),
  asymVaultSeal: (sender, recipientBoxPub, pt, aad = '') => pktFrom(ostruct(fn.asymVSeal, bundleToC(sender), u8(recipientBoxPub), u8(recipientBoxPub).length, u8(pt), u8(pt).length, aad)),
  asymVaultOpen: (pkt, recipient, senderSignPub, aad = '') => ob(fn.asymVOpen, pktTo(pkt), bundleToC(recipient), u8(senderSignPub), u8(senderSignPub).length, aad),

  /* Media entropy */
  entropyFromFile: (p) => oh(fn.entFromFile, p),
  entropyFromFileDeterministic: (p) => oh(fn.entFromFileDet, p),
  entropyFromFiles: (paths) => oh(fn.entFromFiles, paths, paths.length),
  entropyFromFilesDeterministic: (paths) => oh(fn.entFromFilesDet, paths, paths.length),
  entropyDeriveAll: (h) => derived(ostruct(fn.entDeriveAll, h)),
  entropySymmetricKey: (h) => ob(fn.entSymKey, h),
  entropyRaw: (h) => ob(fn.entRaw, h),
  entropyBoost: (h) => ob(fn.entBoost, h),
  entropyInfo(h) { const i = ostruct(fn.entInfo, h); const out = { path: i.path ? koffi.decode(i.path, 'char', -1) : '', fileSize: Number(i.file_size), chunksRead: Number(i.chunks_read), entropyBits: i.entropy_bits }; fn.entInfoFree(i); return out; },
  entropyRefresh: (h) => check(fn.entRefresh(h)),
  entropyAsymBundle: (h) => bundle(ostruct(fn.entAsymBundle, h)),
  entropyFree: (h) => fn.entFree(h),
  keyFromFile: (p) => ob(fn.keyFromFile, p),
  sealFromFile: (p, plaintext, aad = '') => pktFrom(ostruct(fn.sealFromFile, p, plaintext, aad)),
  openFromFile: (p, pkt, aad = '') => ob(fn.openFromFile, p, pktTo(pkt), aad),

  /* EVM / Bitcoin interop */
  keccak256: (m) => ob(fn.keccak, u8(m), u8(m).length),
  ripemd160: (m) => ob(fn.ripemd, u8(m), u8(m).length),
  secp256k1Keygen: () => okp(fn.secpKeygen),
  secp256k1Pubkey: (sk, compressed = false) => ob(fn.secpPub, u8(sk), u8(sk).length, compressed ? 1 : 0),
  secp256k1Sign: (digest32, sk) => ob(fn.secpSign, u8(digest32), u8(sk), u8(sk).length),
  secp256k1Verify: (digest32, sig, pk) => verdict(fn.secpVerify(u8(digest32), u8(sig), u8(sig).length, u8(pk), u8(pk).length)),
  secp256k1Recover: (digest32, sig65) => ob(fn.secpRecover, u8(digest32), u8(sig65)),
  /* P-256 ECDSA with SHA-256 (ES256). Secret key 32 bytes, public key 65 bytes uncompressed, signature 64 bytes r || s. */
  p256Available: () => fn.p256Available() !== 0,
  p256DeterministicNonces: () => fn.p256Available() === 2,
  p256GenerateKey: () => p256Pair(okp(fn.p256Keygen)),
  p256PublicKey: (sk) => ob(fn.p256Pub, u8(sk), u8(sk).length),
  p256Sign: (sk, message) => ob(fn.p256Sign, u8(sk), u8(sk).length, optr(message), olen(message)),
  p256Verify: (pk, message, signature) => olen(pk) !== 0 && olen(signature) !== 0 &&
    verdict(fn.p256Verify(u8(pk), u8(pk).length, optr(message), olen(message), u8(signature), u8(signature).length)),
  p256PrivateKeyFromPkcs8: (der) => p256Split(ob(fn.p256Pkcs8Der, optr(der), olen(der))),
  p256PrivateKeyFromPem: (pem) => { const t = typeof pem === 'string' ? Buffer.from(pem, 'latin1') : pem; return p256Split(ob(fn.p256Pkcs8Pem, optr(t), olen(t))); },

  /* Steganography */
  stegoEmbed: (coverPath, payload, outputPath) => check(fn.stegoEmbed(coverPath, u8(payload), u8(payload).length, outputPath)),
  stegoExtract: (stegoPath) => ob(fn.stegoExtract, stegoPath),
  stegoCapacity: (coverPath) => outCount(0, fn.stegoCapacity, coverPath),

  /* MolecularVault: max-assurance layered encryption */
  molecularSeal: (pt, passphrase, aad = null, ops = 0, mem = 0) => withPassword(passphrase, (z) => ob(fn.molSealZ, u8(pt), u8(pt).length, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0, ops, mem)),
  molecularOpen: (env, passphrase, aad = null) => withPassword(passphrase, (z) => ob(fn.molOpenZ, u8(env), u8(env).length, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  molecularSealWithKey: (pt, masterKey, aad = null) => ob(fn.molSealKey, u8(pt), u8(pt).length, u8(masterKey), u8(masterKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  molecularOpenWithKey: (env, masterKey, aad = null) => ob(fn.molOpenKey, u8(env), u8(env).length, u8(masterKey), u8(masterKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),

  /*
   * Suite: one-call advanced combinations (needs OpenSSL + PQ)
   * Post-quantum message: hybrid X25519+ML-KEM-768 -> MolecularVault.
   */
  suiteSealPq: (pt, recipientKemPublic, aad = null) => ob(fn.suiteSealPq, u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  /* sntrup761 hybrid variant; suiteOpenPq auto-detects the KEM from the envelope. */
  suiteSealPqSntrup: (pt, recipientKemPublic, aad = null) => ob(fn.suiteSealPqSntrup, u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  suiteOpenPq: (env, recipientKemSecret, aad = null) => ob(fn.suiteOpenPq, u8(env), u8(env).length, u8(recipientKemSecret), u8(recipientKemSecret).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  /* Flagship: PQ confidentiality + PQ signature authenticity (verified auth-first). */
  suiteSealSignedPq: (pt, recipientKemPublic, signerSigSecret, aad = null) => ob(fn.suiteSealSignedPq, u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, u8(signerSigSecret), u8(signerSigSecret).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  suiteSealSignedPqSntrup: (pt, recipientKemPublic, signerSigSecret, aad = null) => ob(fn.suiteSealSignedPqSntrup, u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, u8(signerSigSecret), u8(signerSigSecret).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  suiteOpenSignedPq: (env, recipientKemSecret, signerSigPublic, aad = null) => ob(fn.suiteOpenSignedPq, u8(env), u8(env).length, u8(recipientKemSecret), u8(recipientKemSecret).length, u8(signerSigPublic), u8(signerSigPublic).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  /* File-as-key: deterministic media entropy from `path` derives the master. */
  /** suiteSealWithFile with the key media as bytes: the same bytes as a file derive the same master. */
  suiteSealWithMedia: (pt, keyMedia, aad = null) => MediaBytes.suiteSeal(pt, keyMedia, aad),
  /** suiteOpenWithFile with the key media as bytes. */
  suiteOpenWithMedia: (env, keyMedia, aad = null) => MediaBytes.suiteOpen(env, keyMedia, aad),
  suiteSealWithFile: (pt, path, aad = null) => ob(fn.suiteSealWithFile, u8(pt), u8(pt).length, path, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  suiteOpenWithFile: (env, path, aad = null) => ob(fn.suiteOpenWithFile, u8(env), u8(env).length, path, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  /* Keyring-guarded (kr from keyringCreate()/keyringDeserialise()). */
  suiteSealWithKeyringDevice: (pt, kr, factorKey, aad = null) => ob(fn.suiteSealKrDev, u8(pt), u8(pt).length, kr, u8(factorKey), u8(factorKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  suiteOpenWithKeyringDevice: (env, kr, factorKey, aad = null) => ob(fn.suiteOpenKrDev, u8(env), u8(env).length, kr, u8(factorKey), u8(factorKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0),
  suiteSealWithKeyringPassphrase: (pt, kr, passphrase, aad = null) => withPassword(passphrase, (z) => ob(fn.suiteSealKrPwZ, u8(pt), u8(pt).length, kr, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteOpenWithKeyringPassphrase: (env, kr, passphrase, aad = null) => withPassword(passphrase, (z) => ob(fn.suiteOpenKrPwZ, u8(env), u8(env).length, kr, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  /* EVM address (20 bytes) from a 65-byte uncompressed secp256k1 public key. */
  suiteEvmAddress: (secp256k1PublicKey) => ob(fn.suiteEvmAddr, u8(secp256k1PublicKey), u8(secp256k1PublicKey).length),
  /* Threshold (k-of-n): returns { envelope, shares:[record,...] }; open with any k. */
  suiteSealThreshold(pt, n, k, aad = null) {
    const outShares = {};
    const env = ob(fn.suiteSealThr, u8(pt), u8(pt).length, n, k, aad ? u8(aad) : null, aad ? u8(aad).length : 0, outShares);
    const blob = takeBuf(outShares);
    return { envelope: env, shares: splitShareRecords(blob) };
  },
  suiteOpenThreshold(env, shares, aad = null) {
    const blob = Buffer.concat(shares.map(u8));
    return ob(fn.suiteOpenThr, u8(env), u8(env).length, blob, blob.length, aad ? u8(aad) : null, aad ? u8(aad).length : 0);
  },

  /* Box and sealed box (X25519 + XSalsa20-Poly1305). */
  boxKeygen: () => okp(fn.boxKeygen),
  boxEncrypt: (pt, recipientPub, senderSec) => ob(fn.boxEnc, u8(pt), u8(pt).length, u8(recipientPub), u8(recipientPub).length, u8(senderSec), u8(senderSec).length),
  boxDecrypt: (ct, senderPub, recipientSec) => ob(fn.boxDec, u8(ct), u8(ct).length, u8(senderPub), u8(senderPub).length, u8(recipientSec), u8(recipientSec).length),
  sealedboxEncrypt: (pt, recipientPub) => ob(fn.sealEnc, u8(pt), u8(pt).length, u8(recipientPub), u8(recipientPub).length),
  sealedboxDecrypt: (ct, recipientPub, recipientSec) => ob(fn.sealDec, u8(ct), u8(ct).length, u8(recipientPub), u8(recipientPub).length, u8(recipientSec), u8(recipientSec).length),

  /* ML-DSA (FIPS 204); level 0=44, 1=65, 2=87. */
  mlDsaKeygen: (level = 1) => okp(fn.dsaKeygen, level),
  mlDsaSign: (m, sk, level = 1) => ob(fn.dsaSign, u8(m), u8(m).length, u8(sk), u8(sk).length, level),
  mlDsaVerify: (m, sig, pk, level = 1) => verdict(fn.dsaVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length, level)),

  /* SecretStream on a list of chunks: the last chunk carries the FINAL tag. */
  streamEncrypt(key, chunks) {
    const h = oh(fn.streamEncCreate, u8(key));
    try {
      const header = ob(fn.streamEncHeader, h);
      const out = chunks.map((c, i) => ob(fn.streamEncPush, h, u8(c), u8(c).length, i === chunks.length - 1 ? 3 : 0));
      return { header, chunks: out };
    } finally { fn.streamEncFree(h); }
  },
  streamDecrypt(key, header, chunks) {
    const h = oh(fn.streamDecCreate, u8(key), u8(header));
    try {
      return chunks.map((c) => { const tag = Buffer.alloc(1); return ob(fn.streamDecPull, h, u8(c), u8(c).length, tag); });
    } finally { fn.streamDecFree(h); }
  },

  /* X-Wing, Suite v2, Session v2, live entropy, policy and health, hardware slots, FIPS. */
  XWing, HpkeKem, Suite2Id, EngineFeature, Session2, LiveEntropy, liveEntropy, KeyringSlotType, Fips, FipsHash, FipsEnvelope,
  xwingKeygen: XWing.keygen, xwingKeypairFromSeed: XWing.keypairFromSeed,
  xwingEncapsulate: XWing.encapsulate, xwingDecapsulate: XWing.decapsulate,
  hpkeKemAvailable: Hpke.kemAvailable, hpkeKeygenKem: Hpke.keygenKem, hpkeDeriveKeypairKem: Hpke.deriveKeyPairKem,
  hpkeSetupSKem: Hpke.setupSKem, hpkeSetupRKem: Hpke.setupRKem,
  suite2Seal, suite2Open, suite2SuiteOf,
  generateSession2Prekey: Session2.generatePrekey, verifySession2Prekey: Session2.verifyPrekey,
  claimedSession2Initiator: Session2.claimedInitiator, initiateSession2: Session2.initiate, acceptSession2: Session2.accept,
  generateSessionPrekey: Session.generatePrekey, initiateSession: Session.initiate, acceptSession: Session.accept,
  entropyFromFileWithPolicy,
  keyringAddHardwareSlot, keyringSetHardwareBlob, keyringSlotType, keyringHardwareSlot, keyringUnlockWithHardware,
  fipsAvailable: Fips.available, fipsInit: Fips.init, fipsStatus: Fips.status, fipsDigest: Fips.digest, fipsHmac: Fips.hmac,
  fipsHmacVerify: Fips.hmacVerify, fipsHkdf: Fips.hkdf, fipsPbkdf2: Fips.pbkdf2, fipsRandom: Fips.random,
  fipsAesGcmEncrypt: Fips.aesGcmEncrypt, fipsAesGcmDecrypt: Fips.aesGcmDecrypt, fipsP256Keygen: Fips.p256Keygen,
  fipsP256Ecdh: Fips.p256Ecdh, fipsP256Sign: Fips.p256Sign, fipsP256Verify: Fips.p256Verify, fipsP256PublicKey: Fips.p256PublicKey,
  fipsHpkeP256Seal: Fips.hpkeP256Seal, fipsHpkeP256Open: Fips.hpkeP256Open,
  fipsEnvelopeCreate: Fips.envelopeCreate, fipsEnvelopeDeserialise: Fips.envelopeDeserialise,

  /* Tokens: the generic API for every format, PASETO v4.local and cb1 by name, keyed BLAKE2b. */
  Tokens, Paseto, Cb1, TokenStatus, blake2bKeyed, blake2bKeyedInto,
  tokenFormats: Tokens.formats, tokenKeygen: Tokens.keygen, tokenIssue: Tokens.issue, tokenAccept: Tokens.accept,
  tokenPeekFormat: Tokens.peekFormat, tokenPeekFooter: Tokens.peekFooter,
  pasetoV4LocalEncrypt: Paseto.v4LocalEncrypt, pasetoV4LocalDecrypt: Paseto.v4LocalDecrypt,
  cb1LocalEncrypt: Cb1.localEncrypt, cb1LocalDecrypt: Cb1.localDecrypt,
  cb1PublicSign: Cb1.publicSign, cb1PublicVerify: Cb1.publicVerify,

  /* Escape hatch for advanced/raw use. */
  _fn: fn,
  _stegoBytes: StegoBytes,
  _mediaBytes: MediaBytes,
};

/*
 * The layers the Dart packages add on top of the flat API: the media methods
 * on bytes, the domain namespaces, easy mode and the worker-thread runner.
 * Each receives the API object and returns the members it contributes.
 */
const { MediaScratch } = require('./lib/scratch');
Object.assign(module.exports, require('./lib/bytes')(module.exports));
Object.assign(module.exports, require('./lib/namespaces')(module.exports));
Object.assign(module.exports, require('./lib/easy')(module.exports));
Object.assign(module.exports, require('./lib/async')(module.exports));
module.exports.MediaScratch = MediaScratch;
module.exports.SealedStreamSealer = SealedStreamSealer;
module.exports.SealedStreamOpener = SealedStreamOpener;
module.exports.HpkeContext = HpkeContext;
