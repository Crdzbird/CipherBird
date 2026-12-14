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
let _lib = null;
function ensureLoaded() {
  if (_native) return _native;
  const lib = koffi.load(resolveLibPath());
  _lib = lib;

  /* Structs (registered once, on first load). */
  const CryptoBuffer = koffi.struct('CryptoBuffer', { data: 'void *', len: 'size_t' });
  const CryptoBufferResult = koffi.struct('CryptoBufferResult', { buf: CryptoBuffer, error: 'void *' });
  koffi.struct('CryptoPacket', { ciphertext: CryptoBuffer, signature: CryptoBuffer, kdf_salt: CryptoBuffer });
  koffi.struct('CryptoKeyPair', { public_key: CryptoBuffer, secret_key: CryptoBuffer });
  koffi.struct('CryptoAsymBundle', { box_public: CryptoBuffer, box_secret: CryptoBuffer, sign_public: CryptoBuffer, sign_secret: CryptoBuffer });
  koffi.struct('CryptoKemEncapsResult', { ciphertext: CryptoBuffer, shared_secret: CryptoBuffer });
  koffi.struct('CryptoDerivedKeys', { symmetric_key: CryptoBuffer, vault_master_key: CryptoBuffer, signing_seed: CryptoBuffer, box_seed: CryptoBuffer, stream_key: CryptoBuffer, raw_entropy: CryptoBuffer });
  koffi.struct('CryptoEntropyInfo', { path: 'void *', file_size: 'uint64_t', chunks_read: 'uint64_t', entropy_bits: 'double' });
  koffi.struct('CryptoResult', { ok: 'int', error: 'void *' });
  koffi.struct('CryptoFileInspection', { parses: 'int', format: 'uint8', ext_matches: 'int', width: 'uint64_t', height: 'uint64_t', file_size: 'uint64_t', detail: 'void *', error: 'void *' });
  koffi.struct('CryptoHiddenDataReport', { cipherbird_payload: 'int', lsb_chi_square: 'double', lsb_embedding_likelihood: 'double', samples_analysed: 'uint64_t', note: 'void *', error: 'void *' });
  koffi.struct('CryptoHealthReport', { min_entropy_per_byte: 'double', longest_run: 'uint64_t', max_window_count: 'uint64_t', rct_passed: 'int', apt_passed: 'int', error: 'void *' });
  koffi.struct('CryptoSealedInfo', { ok: 'uint8', version: 'uint8', suite: 'uint8', streaming: 'uint8', fingerprint: koffi.array('uint8', 16), kem_ciphertext_len: 'size_t' });
  koffi.struct('CryptoFrostKeyGen', { group_public_key: CryptoBuffer, secret_shares: CryptoBuffer, public_shares: CryptoBuffer, count: 'size_t', error: 'void *' });
  koffi.struct('CryptoFrostCommit', { hiding_nonce: CryptoBuffer, binding_nonce: CryptoBuffer, hiding_commit: CryptoBuffer, binding_commit: CryptoBuffer, error: 'void *' });
  koffi.struct('CryptoOprfBlind', { blind: CryptoBuffer, blinded_element: CryptoBuffer, error: 'void *' });
  koffi.struct('CryptoOpaqueRecord', { record: CryptoBuffer, export_key: CryptoBuffer, error: 'void *' });
  koffi.struct('CryptoOpaqueKe1', { ke1: CryptoBuffer, client_state: CryptoBuffer, error: 'void *' });
  koffi.struct('CryptoOpaqueKe2', { ke2: CryptoBuffer, server_state: CryptoBuffer, error: 'void *' });
  koffi.struct('CryptoOpaqueKe3', { ke3: CryptoBuffer, session_key: CryptoBuffer, export_key: CryptoBuffer, error: 'void *' });

  koffi.struct('CryptoHealthReport2', { min_entropy_per_byte: 'double', mcv_bits_per_byte: 'double', markov_bits_per_byte: 'double', floor_bits_per_byte: 'double', sample_bytes: 'uint64_t', longest_run: 'uint64_t', rct_cutoff: 'uint64_t', max_window_count: 'uint64_t', apt_cutoff: 'uint64_t', apt_window: 'uint64_t', rct_passed: 'int', apt_passed: 'int', summary: 'void *', error: 'void *' });
  koffi.struct('CryptoLiveFeedReport', { accepted: 'int', credited_bits: 'double', credited_bits_total: 'double', ready: 'int', min_entropy_per_byte: 'double', longest_run: 'uint64_t', rct_cutoff: 'uint64_t', rct_passed: 'int', apt_passed: 'int', reason: 'void *', error: 'void *' });
  koffi.struct('CryptoLiveStatus', { chunks_fed: 'uint64_t', chunks_accepted: 'uint64_t', chunks_rejected: 'uint64_t', bytes_fed: 'uint64_t', reseeds: 'uint64_t', credited_bits_total: 'double', credited_bits_since_reseed: 'double', min_credited_bits: 'double', ready: 'int', last_min_entropy_per_byte: 'double', last_longest_run: 'uint64_t', last_rct_cutoff: 'uint64_t', last_reason: 'void *', error: 'void *' });
  koffi.struct('CryptoFipsStatus', { loaded: 'int', self_tests_passed: 'int', approved_mode: 'int', provider_name: 'void *', provider_version: 'void *', module_directory: 'void *', config_file: 'void *' });
  const f = (sig) => lib.func(sig);
  _native = {
  init: f('int cipherbird_init()'), version: f('const char *cipherbird_version()'),
  abiVersion: f('uint32_t cipherbird_abi_version()'), features: f('uint32_t cipherbird_features()'),
  resultFree: f('void cipherbird_result_free(CryptoResult*)'),
  bufferResultFree: f('void cipherbird_buffer_result_free(CryptoBufferResult*)'),
  fileInspectionFree: f('void cipherbird_file_inspection_free(CryptoFileInspection*)'),
  hiddenDataReportFree: f('void cipherbird_hidden_data_report_free(CryptoHiddenDataReport*)'),
  healthReportFree: f('void cipherbird_health_report_free(CryptoHealthReport*)'),
  healthReport2Free: f('void cipherbird_health_report2_free(CryptoHealthReport2*)'),
  liveFeedReportFree: f('void cipherbird_live_feed_report_free(CryptoLiveFeedReport*)'),
  liveStatusFree: f('void cipherbird_live_status_free(CryptoLiveStatus*)'),
  random: f('CryptoBufferResult cipherbird_random_bytes(size_t)'),
  sha256: f('CryptoBufferResult cipherbird_sha256(uint8_t*, size_t)'),
  sha512: f('CryptoBufferResult cipherbird_sha512(uint8_t*, size_t)'),
  blake2b: f('CryptoBufferResult cipherbird_blake2b(uint8_t*, size_t, uint8_t*, size_t)'),
  blake3: f('CryptoBufferResult cipherbird_blake3(uint8_t*, size_t, size_t)'),
  hmac256: f('CryptoBufferResult cipherbird_hmac_sha256(uint8_t*, size_t, uint8_t*, size_t)'),
  hmac256v: f('int cipherbird_hmac_sha256_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  hkdf: f('CryptoBufferResult cipherbird_hkdf_derive(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, size_t)'),
  argonHash: f('CryptoBufferResult cipherbird_argon2id_hash_str(const char*, uint64_t, size_t)'),
  argonVerify: f('int cipherbird_argon2id_verify_str(const char*, const char*)'),
  argonHashZ: f('CryptoBufferResult cipherbird_argon2id_hash_str(uint8_t*, uint64_t, size_t)'),
  argonVerifyZ: f('int cipherbird_argon2id_verify_str(uint8_t*, const char*)'),
  symKeygen: f('CryptoBufferResult cipherbird_sym_keygen()'),
  xEnc: f('CryptoBufferResult cipherbird_xchacha20_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  xDec: f('CryptoBufferResult cipherbird_xchacha20_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  aesAvail: f('int cipherbird_aes256gcm_available()'),
  aesEnc: f('CryptoBufferResult cipherbird_aes256gcm_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  aesDec: f('CryptoBufferResult cipherbird_aes256gcm_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  edKeygen: f('CryptoKeyPair cipherbird_ed25519_keygen()'),
  edSign: f('CryptoBufferResult cipherbird_ed25519_sign(uint8_t*, size_t, uint8_t*, size_t)'),
  edVerify: f('int cipherbird_ed25519_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  xKeygen: f('CryptoKeyPair cipherbird_x25519_keygen()'),
  xShared: f('CryptoBufferResult cipherbird_x25519_shared_secret(uint8_t*, size_t, uint8_t*, size_t)'),
  boxKeygen: f('CryptoKeyPair cipherbird_box_keygen()'),
  boxEnc: f('CryptoBufferResult cipherbird_box_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  boxDec: f('CryptoBufferResult cipherbird_box_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  sealEnc: f('CryptoBufferResult cipherbird_sealedbox_encrypt(uint8_t*, size_t, uint8_t*, size_t)'),
  sealDec: f('CryptoBufferResult cipherbird_sealedbox_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  vCreate: f('void *cipherbird_vault_create(uint8_t*, size_t, int)'),
  vSeal: f('CryptoPacket cipherbird_vault_seal(void*, uint8_t*, size_t, const char*, _Out_ void**)'),
  vOpen: f('CryptoBufferResult cipherbird_vault_open(void*, CryptoPacket*, const char*)'),
  vFree: f('void cipherbird_vault_free(void*)'),
  kemKeygen: f('CryptoKeyPair cipherbird_ml_kem_keygen(int)'),
  kemEncaps: f('CryptoKemEncapsResult cipherbird_ml_kem_encapsulate(uint8_t*, size_t, int, _Out_ void**)'),
  kemDecaps: f('CryptoBufferResult cipherbird_ml_kem_decapsulate(uint8_t*, size_t, uint8_t*, size_t, int)'),
  hyKeygen: f('CryptoKeyPair cipherbird_hybrid_kem_keygen()'),
  hyEncaps: f('CryptoKemEncapsResult cipherbird_hybrid_kem_encapsulate(uint8_t*, size_t, _Out_ void**)'),
  hyDecaps: f('CryptoBufferResult cipherbird_hybrid_kem_decapsulate(uint8_t*, size_t, uint8_t*, size_t)'),
  snKeygen: f('CryptoKeyPair cipherbird_sntrup_x25519_keygen()'),
  snEncaps: f('CryptoKemEncapsResult cipherbird_sntrup_x25519_encapsulate(uint8_t*, size_t, _Out_ void**)'),
  snDecaps: f('CryptoBufferResult cipherbird_sntrup_x25519_decapsulate(uint8_t*, size_t, uint8_t*, size_t)'),
  dsaKeygen: f('CryptoKeyPair cipherbird_ml_dsa_keygen(int)'),
  dsaSign: f('CryptoBufferResult cipherbird_ml_dsa_sign(uint8_t*, size_t, uint8_t*, size_t, int)'),
  dsaVerify: f('int cipherbird_ml_dsa_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, int)'),
  blsKeygen: f('CryptoKeyPair cipherbird_bls_keygen()'),
  blsSign: f('CryptoBufferResult cipherbird_bls_sign(uint8_t*, size_t, uint8_t*, size_t)'),
  blsVerify: f('int cipherbird_bls_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  krCreate: f('void *cipherbird_keyring_create()'),
  krAddDev: f('int cipherbird_keyring_add_device_slot(void*, uint8_t*, size_t)'),
  krAddPw: f('int cipherbird_keyring_add_passphrase_slot(void*, const char*, int)'),
  krCount: f('size_t cipherbird_keyring_slot_count(void*)'),
  krSer: f('CryptoBufferResult cipherbird_keyring_serialise(void*)'),
  krDeser: f('void *cipherbird_keyring_deserialise(uint8_t*, size_t, _Out_ void**)'),
  krUnlockDev: f('CryptoBufferResult cipherbird_keyring_unlock_with_device(void*, uint8_t*, size_t)'),
  krUnlockPw: f('CryptoBufferResult cipherbird_keyring_unlock_with_passphrase(void*, const char*)'),
  krAddPwZ: f('int cipherbird_keyring_add_passphrase_slot(void*, uint8_t*, int)'),
  krUnlockPwZ: f('CryptoBufferResult cipherbird_keyring_unlock_with_passphrase(void*, uint8_t*)'),
  krFree: f('void cipherbird_keyring_free(void*)'),
  bufFree: f('void cipherbird_buffer_free(CryptoBuffer*)'),
  pktFree: f('void cipherbird_packet_free(CryptoPacket*)'),
  kpFree: f('void cipherbird_keypair_free(CryptoKeyPair*)'),
  kemFree: f('void cipherbird_kem_encaps_free(CryptoKemEncapsResult*)'),
  strFree: f('void cipherbird_str_free(void*)'),
  bundleFree: f('void cipherbird_bundle_free(CryptoAsymBundle*)'),
  derivedFree: f('void cipherbird_derived_keys_free(CryptoDerivedKeys*)'),
  entInfoFree: f('void cipherbird_entropy_info_free(CryptoEntropyInfo*)'),

  /* Hash / KDF */
  blake3Keyed: f('CryptoBufferResult cipherbird_blake3_keyed(uint8_t*, size_t, uint8_t*, size_t, size_t)'),
  blake3Derive: f('CryptoBufferResult cipherbird_blake3_derive_key(const char*, uint8_t*, size_t, size_t)'),
  hmac512: f('CryptoBufferResult cipherbird_hmac_sha512(uint8_t*, size_t, uint8_t*, size_t)'),
  hmac512v: f('int cipherbird_hmac_sha512_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  hkdfExtract: f('CryptoBufferResult cipherbird_hkdf_extract(uint8_t*, size_t, uint8_t*, size_t)'),
  hkdfExpand: f('CryptoBufferResult cipherbird_hkdf_expand(uint8_t*, size_t, uint8_t*, size_t, size_t)'),
  argonDerive: f('CryptoBufferResult cipherbird_argon2id_derive(const char*, uint8_t*, size_t, size_t, uint64_t, size_t)'),
  argonDeriveZ: f('CryptoBufferResult cipherbird_argon2id_derive(uint8_t*, uint8_t*, size_t, size_t, uint64_t, size_t)'),

  /* Symmetric: committing AEAD + streaming */
  cmtEnc: f('CryptoBufferResult cipherbird_committing_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  cmtDec: f('CryptoBufferResult cipherbird_committing_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  streamEncCreate: f('void *cipherbird_stream_enc_create(uint8_t*)'),
  streamEncHeader: f('CryptoBufferResult cipherbird_stream_enc_header(void*)'),
  streamEncPush: f('CryptoBufferResult cipherbird_stream_enc_push(void*, uint8_t*, size_t, uint8_t)'),
  streamEncFree: f('void cipherbird_stream_enc_free(void*)'),
  streamDecCreate: f('void *cipherbird_stream_dec_create(uint8_t*, uint8_t*)'),
  streamDecPull: f('CryptoBufferResult cipherbird_stream_dec_pull(void*, uint8_t*, size_t, _Out_ uint8_t*)'),
  streamDecFree: f('void cipherbird_stream_dec_free(void*)'),

  /* Asymmetric extras */
  edKeygenSeed: f('CryptoKeyPair cipherbird_ed25519_keygen_from_seed(uint8_t*, size_t)'),
  secureEqual: f('int cipherbird_secure_equal(uint8_t*, size_t, uint8_t*, size_t)'),

  /* Post-quantum: SLH-DSA + hybrid signatures */
  slhKeygen: f('CryptoKeyPair cipherbird_slh_dsa_keygen(int, int)'),
  slhSign: f('CryptoBufferResult cipherbird_slh_dsa_sign(uint8_t*, size_t, uint8_t*, size_t, int, int)'),
  slhVerify: f('int cipherbird_slh_dsa_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, int, int)'),
  hsKeygen: f('CryptoKeyPair cipherbird_hybrid_sig_keygen()'),
  hsSign: f('CryptoBufferResult cipherbird_hybrid_sig_sign(uint8_t*, size_t, uint8_t*, size_t)'),
  hsVerify: f('int cipherbird_hybrid_sig_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),

  /* BLS extras */
  blsKeygenIkm: f('CryptoKeyPair cipherbird_bls_keygen_from_ikm(uint8_t*, size_t)'),
  blsAgg: f('CryptoBufferResult cipherbird_bls_aggregate(const uint8_t**, size_t*, size_t)'),
  blsAggVerify: f('int cipherbird_bls_aggregate_verify(const uint8_t**, size_t*, const uint8_t**, size_t*, size_t, uint8_t*, size_t)'),

  /* Vault + packet serialisation */
  vFromEntropy: f('void *cipherbird_vault_from_entropy(void*, int)'),
  vPubKey: f('CryptoBufferResult cipherbird_vault_public_key(void*)'),
  vSealBoost: f('CryptoPacket cipherbird_vault_seal_boosted(void*, uint8_t*, size_t, const char*, void*, _Out_ void**)'),
  vOpenBoost: f('CryptoBufferResult cipherbird_vault_open_boosted(void*, CryptoPacket*, const char*, void*)'),
  pktSer: f('CryptoBufferResult cipherbird_packet_serialise(CryptoPacket*)'),
  pktDeser: f('CryptoPacket cipherbird_packet_deserialise(uint8_t*, size_t, _Out_ void**)'),

  /* Asymmetric vault */
  asymBundleGen: f('CryptoAsymBundle cipherbird_asym_bundle_generate()'),
  asymVSeal: f('CryptoPacket cipherbird_asym_vault_seal(CryptoAsymBundle*, uint8_t*, size_t, uint8_t*, size_t, const char*, _Out_ void**)'),
  asymVOpen: f('CryptoBufferResult cipherbird_asym_vault_open(CryptoPacket*, CryptoAsymBundle*, uint8_t*, size_t, const char*)'),

  /* Keyring extra */
  krRemove: f('int cipherbird_keyring_remove_slot(void*, size_t)'),

  /* Media entropy */
  entFromFile: f('void *cipherbird_entropy_from_file(const char*, _Out_ void**)'),
  entFromFileDet: f('void *cipherbird_entropy_from_file_deterministic(const char*, _Out_ void**)'),
  entFromFiles: f('void *cipherbird_entropy_from_files(const char**, size_t, _Out_ void**)'),
  entFromFilesDet: f('void *cipherbird_entropy_from_files_deterministic(const char**, size_t, _Out_ void**)'),
  entDeriveAll: f('CryptoDerivedKeys cipherbird_entropy_derive_all(void*)'),
  entSymKey: f('CryptoBufferResult cipherbird_entropy_symmetric_key(void*)'),
  entRaw: f('CryptoBufferResult cipherbird_entropy_raw(void*)'),
  entBoost: f('CryptoBufferResult cipherbird_entropy_boost(void*)'),
  entInfo: f('CryptoEntropyInfo cipherbird_entropy_info(void*)'),
  entRefresh: f('void cipherbird_entropy_refresh(void*)'),
  entAsymBundle: f('CryptoAsymBundle cipherbird_entropy_asym_bundle(void*, _Out_ void**)'),
  entFree: f('void cipherbird_entropy_free(void*)'),
  keyFromFile: f('CryptoBufferResult cipherbird_key_from_file(const char*)'),
  sealFromFile: f('CryptoPacket cipherbird_seal_from_file(const char*, const char*, const char*, _Out_ void**)'),
  openFromFile: f('CryptoBufferResult cipherbird_open_from_file(const char*, CryptoPacket*, const char*)'),

  /* EVM / Bitcoin interop */
  keccak: f('CryptoBufferResult cipherbird_keccak256(uint8_t*, size_t)'),
  ripemd: f('CryptoBufferResult cipherbird_ripemd160(uint8_t*, size_t)'),
  secpKeygen: f('CryptoKeyPair cipherbird_secp256k1_keygen()'),
  secpPub: f('CryptoBufferResult cipherbird_secp256k1_pubkey(uint8_t*, size_t, int)'),
  secpSign: f('CryptoBufferResult cipherbird_secp256k1_sign(uint8_t*, uint8_t*, size_t)'),
  secpVerify: f('int cipherbird_secp256k1_verify(uint8_t*, uint8_t*, size_t, uint8_t*, size_t)'),
  secpRecover: f('CryptoBufferResult cipherbird_secp256k1_recover(uint8_t*, uint8_t*)'),
  /* P-256 ECDSA with SHA-256 (ES256): raw r || s signatures, strict PKCS#8 import. */
  p256Available: f('int cipherbird_p256_available()'),
  p256Keygen: f('CryptoKeyPair cipherbird_p256_keygen()'),
  p256Pub: f('CryptoBufferResult cipherbird_p256_public_key(uint8_t*, size_t)'),
  p256Sign: f('CryptoBufferResult cipherbird_p256_sign(uint8_t*, size_t, uint8_t*, size_t)'),
  p256Verify: f('int cipherbird_p256_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  p256Pkcs8Der: f('CryptoBufferResult cipherbird_p256_import_pkcs8_der(uint8_t*, size_t)'),
  p256Pkcs8Pem: f('CryptoBufferResult cipherbird_p256_import_pkcs8_pem(uint8_t*, size_t)'),

  /* Steganography */
  stegoEmbed: f('CryptoResult cipherbird_stego_embed(const char*, uint8_t*, size_t, const char*)'),
  stegoExtract: f('CryptoBufferResult cipherbird_stego_extract(const char*)'),
  stegoCapacity: f('size_t cipherbird_stego_capacity(const char*)'),

  /* MolecularVault */
  molSeal: f('CryptoBufferResult cipherbird_molecular_seal(uint8_t*, size_t, const char*, uint8_t*, size_t, uint64_t, size_t)'),
  molOpen: f('CryptoBufferResult cipherbird_molecular_open(uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  molSealZ: f('CryptoBufferResult cipherbird_molecular_seal(uint8_t*, size_t, uint8_t*, uint8_t*, size_t, uint64_t, size_t)'),
  molOpenZ: f('CryptoBufferResult cipherbird_molecular_open(uint8_t*, size_t, uint8_t*, uint8_t*, size_t)'),
  molSealKey: f('CryptoBufferResult cipherbird_molecular_seal_with_key(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  molOpenKey: f('CryptoBufferResult cipherbird_molecular_open_with_key(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),

  /* Suite: one-call advanced combinations */
  suiteSealPq: f('CryptoBufferResult cipherbird_suite_seal_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteSealPqSntrup: f('CryptoBufferResult cipherbird_suite_seal_pq_sntrup(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteOpenPq: f('CryptoBufferResult cipherbird_suite_open_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteSealSignedPq: f('CryptoBufferResult cipherbird_suite_seal_signed_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteSealSignedPqSntrup: f('CryptoBufferResult cipherbird_suite_seal_signed_pq_sntrup(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteOpenSignedPq: f('CryptoBufferResult cipherbird_suite_open_signed_pq(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteSealWithFile: f('CryptoBufferResult cipherbird_suite_seal_with_file(uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  suiteOpenWithFile: f('CryptoBufferResult cipherbird_suite_open_with_file(uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  suiteSealKrDev: f('CryptoBufferResult cipherbird_suite_seal_with_keyring_device(uint8_t*, size_t, void*, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteOpenKrDev: f('CryptoBufferResult cipherbird_suite_open_with_keyring_device(uint8_t*, size_t, void*, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteSealKrPw: f('CryptoBufferResult cipherbird_suite_seal_with_keyring_passphrase(uint8_t*, size_t, void*, const char*, uint8_t*, size_t)'),
  suiteOpenKrPw: f('CryptoBufferResult cipherbird_suite_open_with_keyring_passphrase(uint8_t*, size_t, void*, const char*, uint8_t*, size_t)'),
  suiteSealKrPwZ: f('CryptoBufferResult cipherbird_suite_seal_with_keyring_passphrase(uint8_t*, size_t, void*, uint8_t*, uint8_t*, size_t)'),
  suiteOpenKrPwZ: f('CryptoBufferResult cipherbird_suite_open_with_keyring_passphrase(uint8_t*, size_t, void*, uint8_t*, uint8_t*, size_t)'),
  suiteSealThr: f('CryptoBufferResult cipherbird_suite_seal_threshold(uint8_t*, size_t, uint8_t, uint8_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  /* Flagship/Fortress sealed messaging (tier 0=Flagship, 1=Fortress). */
  sealedGenRecip: f('CryptoKeyPair cipherbird_sealed_generate_recipient(int)'),
  sealedGenSender: f('CryptoKeyPair cipherbird_sealed_generate_sender(int)'),
  sealedSeal: f('CryptoBufferResult cipherbird_sealed_seal(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  sealedOpen: f('CryptoBufferResult cipherbird_sealed_open(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  sealedInspect: f('CryptoSealedInfo cipherbird_sealed_inspect(uint8_t*, size_t)'),
  sealedAddr: f('int cipherbird_sealed_addressed_to(uint8_t*, size_t, uint8_t*, size_t)'),
  sealedSealerBegin: f('void *cipherbird_sealed_sealer_begin(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sealedSealerPreamble: f('CryptoBufferResult cipherbird_sealed_sealer_preamble(void *)'),
  sealedSealerPush: f('CryptoBufferResult cipherbird_sealed_sealer_push(void *, uint8_t*, size_t)'),
  sealedSealerFinalize: f('CryptoBufferResult cipherbird_sealed_sealer_finalize(void *, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  sealedSealerFree: f('void cipherbird_sealed_sealer_free(void *)'),
  sealedOpenerBegin: f('void *cipherbird_sealed_opener_begin(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sealedOpenerPull: f('CryptoBufferResult cipherbird_sealed_opener_pull(void *, uint8_t*, size_t, _Out_ int*)'),
  sealedOpenerFinalize: f('CryptoBufferResult cipherbird_sealed_opener_finalize(void *, uint8_t*, size_t)'),
  sealedOpenerFree: f('void cipherbird_sealed_opener_free(void *)'),
  /* Session: PQ forward-secret ratchet (hybrid KEM Double Ratchet). */
  sessGenPrekey: f('CryptoKeyPair cipherbird_session_generate_prekey()'),
  sessInitiate: f('void *cipherbird_session_initiate(uint8_t*, size_t, _Out_ void**)'),
  sessHandshake: f('CryptoBufferResult cipherbird_session_handshake(void *)'),
  sessAccept: f('void *cipherbird_session_accept(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sessEncrypt: f('CryptoBufferResult cipherbird_session_encrypt(void *, uint8_t*, size_t, uint8_t*, size_t)'),
  sessDecrypt: f('CryptoBufferResult cipherbird_session_decrypt(void *, uint8_t*, size_t, uint8_t*, size_t)'),
  sessFree: f('void cipherbird_session_free(void *)'),

  /* FROST(Ed25519, SHA-512): RFC 9591 threshold signatures. */
  frostKeygen: f('CryptoFrostKeyGen cipherbird_frost_keygen(uint16_t, uint16_t)'),
  frostKgFree: f('void cipherbird_frost_keygen_free(CryptoFrostKeyGen*)'),
  frostCommit: f('CryptoFrostCommit cipherbird_frost_commit(uint8_t*, size_t, uint16_t)'),
  frostCommitNonces: f('CryptoFrostCommit cipherbird_frost_commit_with_nonces(uint16_t, uint8_t*, size_t, uint8_t*, size_t)'),
  frostCommitFree: f('void cipherbird_frost_commit_free(CryptoFrostCommit*)'),
  frostSign: f('CryptoBufferResult cipherbird_frost_sign(uint16_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint16_t*, uint8_t*, uint8_t*, size_t)'),
  frostAggregate: f('CryptoBufferResult cipherbird_frost_aggregate(uint8_t*, size_t, uint8_t*, size_t, uint16_t*, uint8_t*, uint8_t*, size_t, uint8_t*)'),
  frostVerify: f('int cipherbird_frost_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  frostVerifyShare: f('int cipherbird_frost_verify_share(uint16_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint16_t*, uint8_t*, uint8_t*, size_t)'),

  /* HPKE (RFC 9180): DHKEM(X25519, HKDF-SHA256). */
  hpkeKeygen: f('CryptoKeyPair cipherbird_hpke_keygen()'),
  hpkeDerive: f('CryptoKeyPair cipherbird_hpke_derive_keypair(uint8_t*, size_t)'),
  hpkeSetupS: f('void* cipherbird_hpke_setup_s(int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ void**)'),
  hpkeSetupR: f('void* cipherbird_hpke_setup_r(int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  hpkeSeal: f('CryptoBufferResult cipherbird_hpke_seal(void*, uint8_t*, size_t, uint8_t*, size_t)'),
  hpkeOpen: f('CryptoBufferResult cipherbird_hpke_open(void*, uint8_t*, size_t, uint8_t*, size_t)'),
  hpkeExport: f('CryptoBufferResult cipherbird_hpke_export(void*, uint8_t*, size_t, size_t)'),
  hpkeCtxFree: f('void cipherbird_hpke_context_free(void*)'),

  /* ECVRF (RFC 9381): verifiable random function. */
  ecvrfKeygen: f('CryptoKeyPair cipherbird_ecvrf_keygen()'),
  ecvrfPubkey: f('CryptoBufferResult cipherbird_ecvrf_public_key(uint8_t*, size_t)'),
  ecvrfProve: f('CryptoBufferResult cipherbird_ecvrf_prove(uint8_t*, size_t, uint8_t*, size_t)'),
  ecvrfProofToHash: f('CryptoBufferResult cipherbird_ecvrf_proof_to_hash(uint8_t*, size_t)'),
  ecvrfVerify: f('CryptoBufferResult cipherbird_ecvrf_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),

  /* OPRF (RFC 9497): oblivious pseudorandom function. */
  oprfDerive: f('CryptoKeyPair cipherbird_oprf_derive_keypair(uint8_t*, size_t, uint8_t*, size_t)'),
  oprfBlind: f('CryptoOprfBlind cipherbird_oprf_blind(uint8_t*, size_t)'),
  oprfBlindScalar: f('CryptoOprfBlind cipherbird_oprf_blind_with_scalar(uint8_t*, size_t, uint8_t*, size_t)'),
  oprfBlindFree: f('void cipherbird_oprf_blind_free(CryptoOprfBlind*)'),
  oprfBlindEval: f('CryptoBufferResult cipherbird_oprf_blind_evaluate(uint8_t*, size_t, uint8_t*, size_t)'),
  oprfFinalize: f('CryptoBufferResult cipherbird_oprf_finalize(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  oprfEvaluate: f('CryptoBufferResult cipherbird_oprf_evaluate(uint8_t*, size_t, uint8_t*, size_t)'),

  /* OPAQUE aPAKE (OPAQUE-3DH, ristretto255-SHA-512). */
  opaqueRegRequest: f('CryptoOprfBlind cipherbird_opaque_registration_request(uint8_t*, size_t)'),
  opaqueRegResponse: f('CryptoBufferResult cipherbird_opaque_registration_response(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  opaqueFinalize: f('CryptoOpaqueRecord cipherbird_opaque_finalize_request(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  opaqueRecordFree: f('void cipherbird_opaque_record_free(CryptoOpaqueRecord*)'),
  opaqueClientInit: f('CryptoOpaqueKe1 cipherbird_opaque_client_init(uint8_t*, size_t)'),
  opaqueKe1Free: f('void cipherbird_opaque_ke1_free(CryptoOpaqueKe1*)'),
  opaqueServerRespond: f('CryptoOpaqueKe2 cipherbird_opaque_server_respond(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  opaqueKe2Free: f('void cipherbird_opaque_ke2_free(CryptoOpaqueKe2*)'),
  opaqueClientFinish: f('CryptoOpaqueKe3 cipherbird_opaque_client_finish(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  opaqueKe3Free: f('void cipherbird_opaque_ke3_free(CryptoOpaqueKe3*)'),
  opaqueServerFinish: f('CryptoBufferResult cipherbird_opaque_server_finish(uint8_t*, size_t, uint8_t*, size_t)'),

  /* BBS signatures + selective disclosure (BLS12-381-SHA-256). */
  bbsKeygen: f('CryptoKeyPair cipherbird_bbs_keygen(uint8_t*, size_t, uint8_t*, size_t)'),
  bbsSkToPk: f('CryptoBufferResult cipherbird_bbs_sk_to_pk(uint8_t*, size_t)'),
  bbsSign: f('CryptoBufferResult cipherbird_bbs_sign(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t)'),
  bbsVerify: f('int cipherbird_bbs_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t)'),
  bbsProofGen: f('CryptoBufferResult cipherbird_bbs_proof_gen(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t)'),
  bbsProofVerify: f('int cipherbird_bbs_proof_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t)'),
  /* BBS per-verifier pseudonyms + blind issuance (draft -per-verifier-linkability-02). */
  bbsCommitWithNym: f('CryptoBufferResult cipherbird_bbs_commit_with_nym(const uint8_t**, size_t*, size_t, const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsBlindSignWithNym: f('CryptoBufferResult cipherbird_bbs_blind_sign_with_nym(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint8_t*, size_t, uint64_t)'),
  bbsFinalizeNymSecrets: f('CryptoBufferResult cipherbird_bbs_finalize_nym_secrets(const uint8_t**, size_t*, size_t, uint8_t*, size_t)'),
  bbsCalculatePseudonym: f('CryptoBufferResult cipherbird_bbs_calculate_pseudonym(uint8_t*, size_t, const uint8_t**, size_t*, size_t)'),
  bbsProofGenWithPseudonym: f('CryptoBufferResult cipherbird_bbs_proof_gen_with_pseudonym(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, const uint8_t**, size_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t, uint64_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsProofVerifyWithPseudonym: f('int cipherbird_bbs_proof_verify_with_pseudonym(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint64_t, uint64_t, const uint8_t**, size_t*, size_t, uint64_t*, size_t)'),
  /* Standalone blind issuance (draft-irtf-cfrg-bbs-blind-signatures-02, no pseudonyms). */
  bbsBlindCommit: f('CryptoBufferResult cipherbird_bbs_blind_commit(const uint8_t**, size_t*, size_t, _Out_ CryptoBuffer*)'),
  bbsBlindSign: f('CryptoBufferResult cipherbird_bbs_blind_sign(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t)'),
  bbsVerifyBlindSign: f('int cipherbird_bbs_verify_blind_sign(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const uint8_t**, size_t*, size_t, const uint8_t**, size_t*, size_t, uint8_t*, size_t)'),
  bbsHashToScalar: f('CryptoBufferResult cipherbird_bbs_hash_to_scalar(uint8_t*, size_t, uint8_t*, size_t)'),
  /* Incremental BLAKE3 + Noise XX. */
  b3Create: f('void *cipherbird_blake3_hasher_create(uint8_t*, size_t)'),
  b3Update: f('int cipherbird_blake3_hasher_update(void*, uint8_t*, size_t)'),
  b3Finalize: f('CryptoBufferResult cipherbird_blake3_hasher_finalize(void*, size_t)'),
  b3Free: f('void cipherbird_blake3_hasher_free(void*)'),
  noiseCreate: f('void *cipherbird_noise_create(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  noiseWrite: f('CryptoBufferResult cipherbird_noise_write_message(void*, uint8_t*, size_t)'),
  noiseRead: f('CryptoBufferResult cipherbird_noise_read_message(void*, uint8_t*, size_t)'),
  noiseFinished: f('int cipherbird_noise_handshake_finished(void*)'),
  noiseHash: f('CryptoBufferResult cipherbird_noise_handshake_hash(void*)'),
  noiseRemote: f('CryptoBufferResult cipherbird_noise_remote_static(void*)'),
  noiseSplit: f('int cipherbird_noise_split(void*)'),
  noiseEnc: f('CryptoBufferResult cipherbird_noise_encrypt(void*, uint8_t*, size_t, uint8_t*, size_t)'),
  noiseDec: f('CryptoBufferResult cipherbird_noise_decrypt(void*, uint8_t*, size_t, uint8_t*, size_t)'),
  noiseDecAt: f('CryptoBufferResult cipherbird_noise_decrypt_at(void*, uint64_t, uint8_t*, size_t, uint8_t*, size_t)'),
  noiseFree: f('void cipherbird_noise_free(void*)'),
  /* Stateful RNGs, advanced steganography, composed carriers and FEC. */
  drbgInstantiate: f('void *cipherbird_drbg_instantiate(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  drbgGenerate: f('CryptoBufferResult cipherbird_drbg_generate(void*, size_t, uint8_t*, size_t)'),
  drbgReseed: f('CryptoResult cipherbird_drbg_reseed(void*, uint8_t*, size_t, uint8_t*, size_t)'),
  drbgFree: f('void cipherbird_drbg_free(void*)'),
  fortunaNew: f('void *cipherbird_fortuna_new()'),
  fortunaAdd: f('void cipherbird_fortuna_add_entropy(void*, uint8_t, uint8_t*, size_t)'),
  fortunaGen: f('CryptoBufferResult cipherbird_fortuna_generate(void*, size_t)'),
  fortunaReseed: f('void cipherbird_fortuna_reseed(void*)'),
  fortunaCount: f('uint64_t cipherbird_fortuna_reseed_count(void*)'),
  fortunaFree: f('void cipherbird_fortuna_free(void*)'),
  stegoEmbedKeyed: f('CryptoResult cipherbird_stego_embed_keyed(const char*, uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  stegoExtractKeyed: f('CryptoBufferResult cipherbird_stego_extract_keyed(const char*, uint8_t*, size_t)'),
  stegoEmbedEncrypted: f('CryptoResult cipherbird_stego_embed_encrypted(const char*, uint8_t*, size_t, const char*, uint8_t*, size_t)'),
  stegoExtractDecrypt: f('CryptoBufferResult cipherbird_stego_extract_decrypt(const char*, uint8_t*, size_t)'),
  stegoInspect: f('CryptoFileInspection cipherbird_stego_inspect(const char*)'),
  stegoDetectHidden: f('CryptoHiddenDataReport cipherbird_stego_detect_hidden(const char*)'),
  stegoContentDigest: f('CryptoBufferResult cipherbird_stego_content_digest(const char*)'),
  stegoEmbedBytes: f('CryptoBufferResult cipherbird_stego_embed_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t)'),
  stegoExtractBytes: f('CryptoBufferResult cipherbird_stego_extract_bytes(uint8_t*, size_t, uint8_t)'),
  stegoCapacityBytes: f('size_t cipherbird_stego_capacity_bytes(uint8_t*, size_t, uint8_t)'),
  stegoEmbedKeyedBytes: f('CryptoBufferResult cipherbird_stego_embed_keyed_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, uint8_t*, size_t)'),
  stegoExtractKeyedBytes: f('CryptoBufferResult cipherbird_stego_extract_keyed_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t)'),
  stegoEmbedEncryptedBytes: f('CryptoBufferResult cipherbird_stego_embed_encrypted_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t, uint8_t*, size_t)'),
  stegoExtractDecryptBytes: f('CryptoBufferResult cipherbird_stego_extract_decrypt_bytes(uint8_t*, size_t, uint8_t, uint8_t*, size_t)'),
  stegoInspectBytes: f('CryptoFileInspection cipherbird_stego_inspect_bytes(uint8_t*, size_t, uint8_t)'),
  stegoContentDigestBytes: f('CryptoBufferResult cipherbird_stego_content_digest_bytes(uint8_t*, size_t)'),
  stegoDetectHiddenBytes: f('CryptoHiddenDataReport cipherbird_stego_detect_hidden_bytes(uint8_t*, size_t, uint8_t)'),
  entFromBytes: f('void *cipherbird_entropy_from_bytes(uint8_t*, size_t, int, double, int, _Out_ void**)'),
  assessHealthBytes: f('CryptoHealthReport2 cipherbird_entropy_assess_health_bytes(uint8_t*, size_t, size_t, double)'),
  keyFromBytes: f('CryptoBufferResult cipherbird_key_from_bytes(uint8_t*, size_t)'),
  sealWithBytes: f('CryptoPacket cipherbird_seal_with_bytes(uint8_t*, size_t, const char*, const char*, _Out_ void**)'),
  openWithBytes: f('CryptoBufferResult cipherbird_open_with_bytes(uint8_t*, size_t, CryptoPacket*, const char*)'),
  suiteSealWithMedia: f('CryptoBufferResult cipherbird_suite_seal_with_media(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteOpenWithMedia: f('CryptoBufferResult cipherbird_suite_open_with_media(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  physicalSealBytes: f('CryptoBufferResult cipherbird_physical_seal_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t)'),
  physicalOpenBytes: f('CryptoBufferResult cipherbird_physical_open_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t)'),
  imageFactorSealBytes: f('CryptoBufferResult cipherbird_image_factor_seal_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t)'),
  imageFactorOpenBytes: f('CryptoBufferResult cipherbird_image_factor_open_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t)'),
  hpkeStegoSealBytes: f('CryptoBufferResult cipherbird_hpke_stego_seal_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t, _Out_ CryptoBuffer*)'),
  hpkeStegoOpenBytes: f('CryptoBufferResult cipherbird_hpke_stego_open_bytes(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t)'),
  assessFileHealth: f('CryptoHealthReport cipherbird_entropy_assess_file_health(const char*, size_t)'),
  fecEncode: f('CryptoBufferResult cipherbird_fec_encode(uint8_t*, size_t, int)'),
  fecDecode: f('CryptoBufferResult cipherbird_fec_decode(uint8_t*, size_t, int, size_t)'),
  physicalSeal: f('CryptoResult cipherbird_physical_seal(const char*, uint8_t*, size_t, uint8_t*, size_t, const char*, const char*)'),
  physicalOpen: f('CryptoBufferResult cipherbird_physical_open(const char*, uint8_t*, size_t, const char*)'),
  imageFactorSeal: f('CryptoResult cipherbird_image_factor_seal(uint8_t*, size_t, const char*, uint8_t*, size_t, uint8_t*, size_t, const char*, const char*)'),
  imageFactorOpen: f('CryptoBufferResult cipherbird_image_factor_open(uint8_t*, size_t, const char*, uint8_t*, size_t, const char*)'),
  hpkeStegoSeal: f('CryptoBufferResult cipherbird_hpke_stego_seal(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const char*, const char*)'),
  hpkeStegoOpen: f('CryptoBufferResult cipherbird_hpke_stego_open(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, const char*)'),
  bbsRandomScalar: f('CryptoBufferResult cipherbird_bbs_random_scalar()'),
  suiteOpenThr: f('CryptoBufferResult cipherbird_suite_open_threshold(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suiteEvmAddr: f('CryptoBufferResult cipherbird_suite_evm_address(uint8_t*, size_t)'),
  /* Media entropy with an explicit policy and the calibrated health report. */
  entFromFilePolicy: f('void *cipherbird_entropy_from_file_with_policy(const char*, int, double, int, _Out_ void**)'),
  assessFileHealth2: f('CryptoHealthReport2 cipherbird_entropy_assess_file_health_v2(const char*, size_t, double)'),
  /* Live entropy: a continuous source fed by a stream. */
  liveNew: f('void *cipherbird_live_entropy_new(double, int, double, _Out_ void**)'),
  liveFeed: f('CryptoLiveFeedReport cipherbird_live_entropy_feed(void*, uint8_t*, size_t, uint8_t)'),
  liveGenerate: f('CryptoBufferResult cipherbird_live_entropy_generate(void*, size_t)'),
  liveStatus: f('CryptoLiveStatus cipherbird_live_entropy_status(void*)'),
  liveFree: f('void cipherbird_live_entropy_free(void*)'),
  /* Keyring hardware slots (a platform key module wraps the factor). */
  krAddHw: f('CryptoBufferResult cipherbird_keyring_add_hardware_slot(void*, uint8_t*, size_t)'),
  krSetHwBlob: f('int cipherbird_keyring_set_hardware_blob(void*, size_t, uint8_t*, size_t)'),
  krSlotType: f('int cipherbird_keyring_slot_type(void*, size_t)'),
  krHwSlot: f('int cipherbird_keyring_hardware_slot(void*, size_t, _Out_ CryptoBuffer*, _Out_ CryptoBuffer*)'),
  krUnlockHw: f('CryptoBufferResult cipherbird_keyring_unlock_with_hardware(void*, size_t, uint8_t*, size_t)'),
  /* X-Wing (ML-KEM-768 + X25519). */
  xwKeygen: f('CryptoKeyPair cipherbird_xwing_keygen()'),
  xwFromSeed: f('CryptoKeyPair cipherbird_xwing_keypair_from_seed(uint8_t*, size_t)'),
  xwEncaps: f('CryptoKemEncapsResult cipherbird_xwing_encapsulate(uint8_t*, size_t, _Out_ void**)'),
  xwDecaps: f('CryptoBufferResult cipherbird_xwing_decapsulate(uint8_t*, size_t, uint8_t*, size_t)'),
  /* HPKE with a selectable KEM. */
  hpkeKemAvail: f('int cipherbird_hpke_kem_available(int)'),
  hpkeKeygenKem: f('CryptoKeyPair cipherbird_hpke_keygen_kem(int)'),
  hpkeDeriveKem: f('CryptoKeyPair cipherbird_hpke_derive_keypair_kem(int, uint8_t*, size_t)'),
  hpkeSetupSKem: f('void* cipherbird_hpke_setup_s_kem(int, int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*, _Out_ void**)'),
  hpkeSetupRKem: f('void* cipherbird_hpke_setup_r_kem(int, int, int, int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  /* Suite v2 signed sealed envelopes. */
  suite2Seal: f('CryptoBufferResult cipherbird_suite2_seal(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, int)'),
  suite2Open: f('CryptoBufferResult cipherbird_suite2_open(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  suite2SuiteOf: f('int cipherbird_suite2_suite_of(uint8_t*, size_t)'),
  /* Session v2: the X-Wing ratchet behind an authenticated handshake. */
  sess2GenPrekey: f('CryptoKeyPair cipherbird_session2_generate_prekey(uint8_t*, size_t)'),
  sess2VerifyPrekey: f('CryptoBufferResult cipherbird_session2_verify_prekey(uint8_t*, size_t, uint8_t*, size_t)'),
  sess2Initiate: f('void *cipherbird_session2_initiate(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sess2Handshake: f('CryptoBufferResult cipherbird_session2_handshake(void *)'),
  sess2Claimed: f('CryptoBufferResult cipherbird_session2_claimed_initiator(uint8_t*, size_t)'),
  sess2Accept: f('void *cipherbird_session2_accept(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ void**)'),
  sess2Encrypt: f('CryptoBufferResult cipherbird_session2_encrypt(void *, uint8_t*, size_t, uint8_t*, size_t)'),
  sess2Decrypt: f('CryptoBufferResult cipherbird_session2_decrypt(void *, uint8_t*, size_t, uint8_t*, size_t)'),
  sess2Free: f('void cipherbird_session2_free(void *)'),
  /* FIPS profile (OpenSSL FIPS Provider); every call fails outside that profile. */
  fipsAvailable: f('int cipherbird_fips_available()'),
  fipsInit: f('CryptoResult cipherbird_fips_init(const char*, const char*)'),
  fipsStatus: f('CryptoFipsStatus cipherbird_fips_status()'),
  fipsStatusFree: f('void cipherbird_fips_status_free(CryptoFipsStatus*)'),
  fipsDigest: f('CryptoBufferResult cipherbird_fips_digest(int, uint8_t*, size_t)'),
  fipsHmac: f('CryptoBufferResult cipherbird_fips_hmac(int, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsHmacVerify: f('int cipherbird_fips_hmac_verify(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsHkdf: f('CryptoBufferResult cipherbird_fips_hkdf(int, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, size_t)'),
  fipsPbkdf2: f('CryptoBufferResult cipherbird_fips_pbkdf2(int, uint8_t*, size_t, uint8_t*, size_t, uint32_t, size_t)'),
  fipsRandom: f('CryptoBufferResult cipherbird_fips_random(size_t)'),
  fipsAesGcmEnc: f('CryptoBufferResult cipherbird_fips_aes_gcm_encrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsAesGcmDec: f('CryptoBufferResult cipherbird_fips_aes_gcm_decrypt(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsP256Keygen: f('CryptoKeyPair cipherbird_fips_p256_keygen()'),
  fipsP256Ecdh: f('CryptoBufferResult cipherbird_fips_p256_ecdh(uint8_t*, size_t, uint8_t*, size_t)'),
  fipsP256Sign: f('CryptoBufferResult cipherbird_fips_p256_sign(uint8_t*, size_t, uint8_t*, size_t)'),
  fipsP256Verify: f('int cipherbird_fips_p256_verify(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  fipsP256Pub: f('CryptoBufferResult cipherbird_fips_p256_public_key(uint8_t*, size_t)'),
  fipsEnvCreate: f('void *cipherbird_fips_envelope_create(_Out_ void**)'),
  fipsEnvDeser: f('void *cipherbird_fips_envelope_deserialise(uint8_t*, size_t, _Out_ void**)'),
  fipsEnvAddPw: f('CryptoResult cipherbird_fips_envelope_add_passphrase_slot(void*, uint8_t*, size_t, uint32_t)'),
  fipsEnvAddKey: f('CryptoResult cipherbird_fips_envelope_add_key_slot(void*, uint8_t*, size_t)'),
  fipsEnvUnlockPw: f('CryptoBufferResult cipherbird_fips_envelope_unlock_with_passphrase(void*, uint8_t*, size_t)'),
  fipsEnvUnlockKey: f('CryptoBufferResult cipherbird_fips_envelope_unlock_with_key(void*, uint8_t*, size_t)'),
  fipsEnvRemove: f('CryptoResult cipherbird_fips_envelope_remove_slot(void*, size_t)'),
  fipsEnvCount: f('size_t cipherbird_fips_envelope_slot_count(void*)'),
  fipsEnvSer: f('CryptoBufferResult cipherbird_fips_envelope_serialise(void*)'),
  fipsEnvFree: f('void cipherbird_fips_envelope_free(void*)'),
  fipsHpkeSeal: f('CryptoBufferResult cipherbird_fips_hpke_p256_seal(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, _Out_ CryptoBuffer*)'),
  fipsHpkeOpen: f('CryptoBufferResult cipherbird_fips_hpke_p256_open(uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  /* Keyed BLAKE2b with a chosen output length, allocating and into a caller buffer. */
  blake2bKeyed: f('CryptoBufferResult cipherbird_blake2b_keyed(uint8_t*, size_t, uint8_t*, size_t, size_t)'),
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
  tokenFormats: f('size_t cipherbird_token_formats(uint8_t*, size_t)'),
  tokenIssueLen: f('size_t cipherbird_token_issue_len(const char*, size_t, size_t)'),
  tokenAcceptCap: f('size_t cipherbird_token_accept_cap(const char*, size_t)'),
  tokenKeygen: f('int cipherbird_token_keygen(const char*, uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, _Out_ size_t*)'),
  tokenIssue: f('int cipherbird_token_issue(const char*, uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  tokenAccept: f('int cipherbird_token_accept(const char*, uint8_t*, size_t, _Out_ size_t*, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t, uint8_t*, size_t)'),
  tokenPeekFormat: f('size_t cipherbird_token_peek_format(uint8_t*, size_t, uint8_t*, size_t)'),
  tokenPeekFooter: f('int cipherbird_token_peek_footer(uint8_t*, size_t, uint8_t*, size_t, _Out_ size_t*)'),
  };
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
function consume(r) {
  if ((!r.buf.data || Number(r.buf.len) === 0) && r.error) {
    const m = koffi.decode(r.error, 'char', -1); fn.strFree(r.error); throw new Error(m);
  }
  const out = b(r.buf); fn.bufFree(r.buf); return out;
}
function kp(k) { const pub = b(k.public_key), sec = b(k.secret_key); fn.kpFree(k); return { publicKey: pub, secretKey: sec }; }
function requiredKp(k, what) {
  const pair = kp(k);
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

/* Throw if a `_Out_ void**` error slot was populated. */
function outErr(e) { if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); } }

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
  if (a.init() !== 0) throw new Error('cipherbird: init failed');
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
  preamble() { return consume(fn.sealedSealerPreamble(this._h)); }
  push(chunk) { return consume(fn.sealedSealerPush(this._h, u8(chunk), u8(chunk).length)); }
  finalize(last = null) {
    const outTrailer = {};
    const ciphertext = consume(fn.sealedSealerFinalize(this._h, last ? u8(last) : null, last ? u8(last).length : 0, outTrailer));
    const trailer = (outTrailer.data && Number(outTrailer.len) > 0)
      ? decodeBytes(outTrailer.data, Number(outTrailer.len)) : Buffer.alloc(0);
    fn.bufFree(outTrailer);
    return { ciphertext, trailer };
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
    const plaintext = consume(fn.sealedOpenerPull(this._h, u8(ct), u8(ct).length, outFinal));
    return { plaintext, final: outFinal[0] === 1 };
  }
  finalize(trailer) { consume(fn.sealedOpenerFinalize(this._h, u8(trailer), u8(trailer).length)); return true; }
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
    const r = kp(fn.sealedGenRecip(tier));
    const s = kp(fn.sealedGenSender(tier));
    return new Identity(tier, r.publicKey, r.secretKey, s.publicKey, s.secretKey);
  }
  seal(plaintext, recipientPublic, opts = null) {
    return consume(fn.sealedSeal(this.tier, u8(plaintext), u8(plaintext).length,
      u8(recipientPublic), u8(recipientPublic).length, u8(this.senderSecret), u8(this.senderSecret).length,
      _optA(opts), _optAL(opts), _optP(opts), _optPL(opts)));
  }
  open(envelope, senderPublic, opts = null) {
    return consume(fn.sealedOpen(this.tier, u8(envelope), u8(envelope).length,
      u8(this.recipientSecret), u8(this.recipientSecret).length,
      u8(this.recipientPublic), u8(this.recipientPublic).length,
      u8(senderPublic), u8(senderPublic).length,
      _optA(opts), _optAL(opts), _optP(opts), _optPL(opts)));
  }
  newStreamSealer(recipientPublic, opts = null) {
    const e = [null];
    const h = fn.sealedSealerBegin(this.tier, u8(recipientPublic), u8(recipientPublic).length,
      u8(this.senderSecret), u8(this.senderSecret).length, _optP(opts), _optPL(opts), e);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    if (!h) throw new Error('cipherbird: stream sealer begin failed');
    return new SealedStreamSealer(h);
  }
  newStreamOpener(preamble, senderPublic, opts = null) {
    const e = [null];
    const h = fn.sealedOpenerBegin(this.tier, u8(preamble), u8(preamble).length,
      u8(this.recipientSecret), u8(this.recipientSecret).length,
      u8(this.recipientPublic), u8(this.recipientPublic).length,
      u8(senderPublic), u8(senderPublic).length, _optP(opts), _optPL(opts), e);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    if (!h) throw new Error('cipherbird: stream opener begin failed');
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
  static generatePrekey() { return kp(fn.sessGenPrekey()); }

  /** Initiator: start a session to the responder's prekey public key. */
  static initiate(responderPrekeyPublic) {
    const e = [null];
    const h = fn.sessInitiate(u8(responderPrekeyPublic), u8(responderPrekeyPublic).length, e);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    if (!h) throw new Error('cipherbird: session initiate failed');
    return new Session(h);
  }

  /** The handshake message to send to the responder (Session.accept). */
  handshake() { return consume(fn.sessHandshake(this._h)); }

  /** Responder: accept a handshake with your prekey (public + secret). */
  static accept(handshake, prekeyPublic, prekeySecret) {
    const e = [null];
    const h = fn.sessAccept(u8(handshake), u8(handshake).length,
      u8(prekeyPublic), u8(prekeyPublic).length, u8(prekeySecret), u8(prekeySecret).length, e);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    if (!h) throw new Error('cipherbird: session accept failed');
    return new Session(h);
  }

  encrypt(plaintext, aad = null) {
    return consume(fn.sessEncrypt(this._h, u8(plaintext), u8(plaintext).length,
      aad ? u8(aad) : null, aad ? u8(aad).length : 0));
  }
  decrypt(message, aad = null) {
    return consume(fn.sessDecrypt(this._h, u8(message), u8(message).length,
      aad ? u8(aad) : null, aad ? u8(aad).length : 0));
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
  if (c.error) { const m = koffi.decode(c.error, 'char', -1); fn.frostCommitFree(c); throw new Error(m); }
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
    const kg = fn.frostKeygen(n, t);
    if (kg.error) { const m = koffi.decode(kg.error, 'char', -1); fn.frostKgFree(kg); throw new Error(m); }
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
    return frostCommitOut(fn.frostCommit(u8(shareSecret), u8(shareSecret).length, identifier), identifier);
  },
  /** Deterministic round-1 commit from caller nonces (test vectors). */
  commitWithNonces(identifier, hiding, binding) {
    return frostCommitOut(fn.frostCommitNonces(identifier, u8(hiding), u8(hiding).length, u8(binding), u8(binding).length), identifier);
  },
  /** Round 2: this participant's 32-byte signature share. */
  sign(identifier, shareSecret, groupPublicKey, nonces, msg, commitments) {
    const { ids, hid, bnd } = frostBufs(commitments);
    return consume(fn.frostSign(identifier, u8(shareSecret), u8(shareSecret).length,
      u8(groupPublicKey), u8(groupPublicKey).length,
      u8(nonces.hiding), u8(nonces.hiding).length,
      u8(nonces.binding), u8(nonces.binding).length,
      u8(msg), u8(msg).length, ids, hid, bnd, commitments.length));
  },
  /** Aggregate shares -> one 64-byte Ed25519 signature. */
  aggregate(groupPublicKey, msg, commitments, sigShares) {
    const { ids, hid, bnd } = frostBufs(commitments);
    const flat = Buffer.concat(sigShares.map(u8));
    return consume(fn.frostAggregate(u8(groupPublicKey), u8(groupPublicKey).length,
      u8(msg), u8(msg).length, ids, hid, bnd, commitments.length, flat));
  },
  /** Verify an aggregate signature (standard Ed25519). */
  verify(msg, sig, groupPublicKey) {
    return fn.frostVerify(u8(msg), u8(msg).length, u8(sig), u8(sig).length, u8(groupPublicKey), u8(groupPublicKey).length) === 1;
  },
  /** Verify one participant's signature share against its public share. */
  verifyShare(identifier, publicShare, sigShare, commitment, groupPublicKey, msg, commitments) {
    const { ids, hid, bnd } = frostBufs(commitments);
    return fn.frostVerifyShare(identifier, u8(publicShare), u8(publicShare).length,
      u8(sigShare), u8(sigShare).length,
      u8(commitment.hiding), u8(commitment.hiding).length,
      u8(commitment.binding), u8(commitment.binding).length,
      u8(groupPublicKey), u8(groupPublicKey).length,
      u8(msg), u8(msg).length, ids, hid, bnd, commitments.length) === 1;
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
  seal(plaintext, aad = null) { return consume(fn.hpkeSeal(this._h, optr(aad), olen(aad), u8(plaintext), u8(plaintext).length)); }
  open(ciphertext, aad = null) { return consume(fn.hpkeOpen(this._h, optr(aad), olen(aad), u8(ciphertext), u8(ciphertext).length)); }
  export(exporterContext, length) { return consume(fn.hpkeExport(this._h, optr(exporterContext), olen(exporterContext), length)); }
  close() { if (this._h) { fn.hpkeCtxFree(this._h); this._h = null; } }
}

const Hpke = {
  Kdf: HpkeKdf, Aead: HpkeAead, Mode: HpkeMode,
  keygen() { return kp(fn.hpkeKeygen()); },
  deriveKeyPair(ikm) { return kp(fn.hpkeDerive(u8(ikm), u8(ikm).length)); },
  /** Sender key schedule. opts: { psk, pskId, skS } as needed by the mode. */
  setupS(kdf, aead, mode, recipientPublic, info, opts = {}) {
    const encBox = [{}]; const e = [null];
    const h = fn.hpkeSetupS(kdf, aead, mode, u8(recipientPublic), u8(recipientPublic).length,
      u8(info), u8(info).length, optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId),
      optr(opts.skS), olen(opts.skS), encBox, e);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    if (!h) throw new Error('cipherbird: hpke setup_s failed');
    const enc = b(encBox[0]); fn.bufFree(encBox[0]);
    return { enc, context: new HpkeContext(h) };
  },
  /** Receiver key schedule. opts: { psk, pskId, pkS } as needed by the mode. */
  setupR(kdf, aead, mode, enc, recipientSecret, info, opts = {}) {
    const e = [null];
    const h = fn.hpkeSetupR(kdf, aead, mode, u8(enc), u8(enc).length,
      u8(recipientSecret), u8(recipientSecret).length, u8(info), u8(info).length,
      optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId), optr(opts.pkS), olen(opts.pkS), e);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    if (!h) throw new Error('cipherbird: hpke setup_r failed');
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
  keygen() { return kp(fn.ecvrfKeygen()); },
  publicKey(secretKey) { return consume(fn.ecvrfPubkey(u8(secretKey), u8(secretKey).length)); },
  prove(secretKey, alpha) { return consume(fn.ecvrfProve(u8(secretKey), u8(secretKey).length, u8(alpha), u8(alpha).length)); },
  proofToHash(proof) { return consume(fn.ecvrfProofToHash(u8(proof), u8(proof).length)); },
  /** Returns the 64-byte beta on success; throws if the proof is invalid. */
  verify(publicKey, alpha, proof) {
    return consume(fn.ecvrfVerify(u8(publicKey), u8(publicKey).length, u8(alpha), u8(alpha).length, u8(proof), u8(proof).length));
  },
};

/*
 * BBS: multi-message signatures + selective disclosure (BLS12-381)
 * Sign a vector of messages; derive a proof revealing only a chosen subset while
 * proving a valid signature covers all of them (anonymous credentials).
 */
const Bbs = {
  keygen(keyMaterial, keyInfo = null) {
    const k = kp(fn.bbsKeygen(u8(keyMaterial), u8(keyMaterial).length, keyInfo ? u8(keyInfo) : null, keyInfo ? u8(keyInfo).length : 0));
    if (k.publicKey.length === 0) throw new Error('cipherbird: bbs keygen failed (key material must be >= 32 bytes)');
    return k;
  },
  skToPk(secretKey) { return consume(fn.bbsSkToPk(u8(secretKey), u8(secretKey).length)); },
  sign(secretKey, publicKey, header, messages) {
    const m = messages.map(u8);
    return consume(fn.bbsSign(u8(secretKey), u8(secretKey).length, u8(publicKey), u8(publicKey).length,
      u8(header), u8(header).length, m, m.map((x) => x.length), m.length));
  },
  verify(publicKey, signature, header, messages) {
    const m = messages.map(u8);
    return fn.bbsVerify(u8(publicKey), u8(publicKey).length, u8(signature), u8(signature).length,
      u8(header), u8(header).length, m, m.map((x) => x.length), m.length) === 1;
  },
  proofGen(publicKey, signature, header, ph, messages, disclosedIndexes) {
    const m = messages.map(u8);
    return consume(fn.bbsProofGen(u8(publicKey), u8(publicKey).length, u8(signature), u8(signature).length,
      u8(header), u8(header).length, u8(ph), u8(ph).length, m, m.map((x) => x.length), m.length,
      disclosedIndexes, disclosedIndexes.length));
  },
  proofVerify(publicKey, proof, header, ph, disclosedMessages, disclosedIndexes) {
    const m = disclosedMessages.map(u8);
    return fn.bbsProofVerify(u8(publicKey), u8(publicKey).length, u8(proof), u8(proof).length,
      u8(header), u8(header).length, u8(ph), u8(ph).length, m, m.map((x) => x.length), m.length,
      disclosedIndexes, disclosedIndexes.length) === 1;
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
    const cwp = consume(fn.bbsCommitWithNym(cm, cm.map((x) => x.length), cm.length,
      pm, pm.map((x) => x.length), pm.length, outBlind));
    const secretProverBlind = b(outBlind); fn.bufFree(outBlind);
    return { commitmentWithProof: cwp, secretProverBlind };
  },
  /** Blind-sign over the commitment + signer messages -> 80-byte signature. */
  blindSignWithNym(secretKey, publicKey, commitmentWithProof, header, messages, signerNymEntropy, lengthNymVector) {
    const m = messages.map(u8);
    return consume(fn.bbsBlindSignWithNym(u8(secretKey), u8(secretKey).length, u8(publicKey), u8(publicKey).length,
      u8(commitmentWithProof), u8(commitmentWithProof).length, u8(header), u8(header).length,
      m, m.map((x) => x.length), m.length, u8(signerNymEntropy), u8(signerNymEntropy).length, lengthNymVector));
  },
  /** nym_secrets = proverNyms with the last element += signerNymEntropy (concatenated 32-byte scalars). */
  finalizeNymSecrets(proverNyms, signerNymEntropy) {
    const pm = proverNyms.map(u8);
    return consume(fn.bbsFinalizeNymSecrets(pm, pm.map((x) => x.length), pm.length,
      u8(signerNymEntropy), u8(signerNymEntropy).length));
  },
  /** Deterministic pseudonym (48-byte compressed G1 point) for a context. */
  calculatePseudonym(contextId, nymSecrets) {
    const nm = nymSecrets.map(u8);
    return consume(fn.bbsCalculatePseudonym(u8(contextId), u8(contextId).length, nm, nm.map((x) => x.length), nm.length));
  },
  /** Pseudonym-bound selective-disclosure proof -> { proof, pseudonym }. */
  proofGenWithPseudonym(publicKey, signature, header, ph, contextId, signerMessages, committedMessages,
    secretProverBlind, nymSecrets, disclosedSignerIndexes, disclosedCommittedIndexes) {
    const sm = signerMessages.map(u8); const cm = committedMessages.map(u8); const nm = nymSecrets.map(u8);
    const outNym = {};
    const proof = consume(fn.bbsProofGenWithPseudonym(u8(publicKey), u8(publicKey).length,
      u8(signature), u8(signature).length, u8(header), u8(header).length, u8(ph), u8(ph).length,
      u8(contextId), u8(contextId).length, sm, sm.map((x) => x.length), sm.length,
      cm, cm.map((x) => x.length), cm.length, u8(secretProverBlind), u8(secretProverBlind).length,
      nm, nm.map((x) => x.length), nm.length,
      disclosedSignerIndexes, disclosedSignerIndexes.length,
      disclosedCommittedIndexes, disclosedCommittedIndexes.length, outNym));
    const pseudonym = b(outNym); fn.bufFree(outNym);
    return { proof, pseudonym };
  },
  /** Verify a pseudonym-bound proof. disclosedMessages/disclosedIndexes are the
   *  COMBINED signer+committed disclosures (committed index j passed as j+L+1). */
  proofVerifyWithPseudonym(publicKey, proof, header, ph, contextId, pseudonym, L, lengthNymVector,
    disclosedMessages, disclosedIndexes) {
    const m = disclosedMessages.map(u8);
    return fn.bbsProofVerifyWithPseudonym(u8(publicKey), u8(publicKey).length, u8(proof), u8(proof).length,
      u8(header), u8(header).length, u8(ph), u8(ph).length, u8(contextId), u8(contextId).length,
      u8(pseudonym), u8(pseudonym).length, L, lengthNymVector,
      m, m.map((x) => x.length), m.length, disclosedIndexes, disclosedIndexes.length) === 1;
  },

  /*
   * Standalone blind issuance (draft-irtf-cfrg-bbs-blind-signatures-02, no
   * pseudonyms). secretProverBlind is a 32-byte big-endian scalar.
   */

  /** Commit committedMessages -> { commitmentWithProof, secretProverBlind }. */
  blindCommit(committedMessages) {
    const cm = committedMessages.map(u8);
    const outBlind = {};
    const cwp = consume(fn.bbsBlindCommit(cm, cm.map((x) => x.length), cm.length, outBlind));
    const secretProverBlind = b(outBlind); fn.bufFree(outBlind);
    return { commitmentWithProof: cwp, secretProverBlind };
  },
  /** Blind-sign over the commitment + signer messages -> 80-byte signature. */
  blindSign(secretKey, publicKey, commitmentWithProof, header, messages) {
    const m = messages.map(u8);
    return consume(fn.bbsBlindSign(u8(secretKey), u8(secretKey).length, u8(publicKey), u8(publicKey).length,
      u8(commitmentWithProof), u8(commitmentWithProof).length, u8(header), u8(header).length,
      m, m.map((x) => x.length), m.length));
  },
  /** Verify a blind signature over messages + committedMessages using secretProverBlind. */
  verifyBlindSign(publicKey, signature, header, messages, committedMessages, secretProverBlind) {
    const m = messages.map(u8); const cm = committedMessages.map(u8);
    return fn.bbsVerifyBlindSign(u8(publicKey), u8(publicKey).length, u8(signature), u8(signature).length,
      u8(header), u8(header).length, m, m.map((x) => x.length), m.length,
      cm, cm.map((x) => x.length), cm.length, u8(secretProverBlind), u8(secretProverBlind).length) === 1;
  },

  /*
   * Canonical scalar helpers (issue #5). Both return a 32-byte big-endian
   * value strictly < r, ready to feed the pseudonym / blind-issuance API.
   */

  /** Deterministically map (msg, dst) -> canonical scalar in [0, r). Use for a
   *  stable per-holder nym seed: nymSeed = hashToScalar(memberSecret, dst). */
  hashToScalar(msg, dst) {
    return consume(fn.bbsHashToScalar(u8(msg), u8(msg).length, u8(dst), u8(dst).length));
  },
  /** A fresh cryptographically-random canonical scalar in [0, r) (32 bytes BE). */
  randomScalar() { return consume(fn.bbsRandomScalar()); },
};

/*
 * OPRF: Oblivious Pseudorandom Function (RFC 9497)
 * Client blinds its input; server evaluates under its key without seeing it;
 * client unblinds to the PRF output. Privacy Pass, PSI, password hardening.
 */
const Oprf = {
  deriveKeyPair(seed, info = null) {
    const k = kp(fn.oprfDerive(u8(seed), u8(seed).length, info ? u8(info) : null, info ? u8(info).length : 0));
    if (k.publicKey.length === 0) throw new Error('cipherbird: oprf derive_keypair failed');
    return k;
  },
  blind(input) {
    const r = fn.oprfBlind(u8(input), u8(input).length);
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.oprfBlindFree(r); throw new Error(m); }
    const out = { blind: b(r.blind), blindedElement: b(r.blinded_element) };
    fn.oprfBlindFree(r);
    return out;
  },
  blindWithScalar(input, blindScalar) {
    const r = fn.oprfBlindScalar(u8(input), u8(input).length, u8(blindScalar), u8(blindScalar).length);
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.oprfBlindFree(r); throw new Error(m); }
    const out = { blind: b(r.blind), blindedElement: b(r.blinded_element) };
    fn.oprfBlindFree(r);
    return out;
  },
  blindEvaluate(secretKey, blindedElement) {
    return consume(fn.oprfBlindEval(u8(secretKey), u8(secretKey).length, u8(blindedElement), u8(blindedElement).length));
  },
  finalize(input, blindScalar, evaluatedElement) {
    return consume(fn.oprfFinalize(u8(input), u8(input).length, u8(blindScalar), u8(blindScalar).length, u8(evaluatedElement), u8(evaluatedElement).length));
  },
  evaluate(secretKey, input) {
    return consume(fn.oprfEvaluate(u8(secretKey), u8(secretKey).length, u8(input), u8(input).length));
  },
};

/*
 * OPAQUE: asymmetric PAKE (OPAQUE-3DH, ristretto255-SHA-512)
 * Client and server agree on a session key from a password that never leaves the
 * client and is never stored server-side. Registration, then a 3DH login.
 */
const Opaque = {
  registrationRequest(password) {
    const r = fn.opaqueRegRequest(u8(password), u8(password).length);
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.oprfBlindFree(r); throw new Error(m); }
    const out = { blind: b(r.blind), request: b(r.blinded_element) };
    fn.oprfBlindFree(r);
    return out;
  },
  registrationResponse(request, serverPublicKey, credentialIdentifier, oprfSeed) {
    return consume(fn.opaqueRegResponse(u8(request), u8(request).length, u8(serverPublicKey), u8(serverPublicKey).length,
      u8(credentialIdentifier), u8(credentialIdentifier).length, u8(oprfSeed), u8(oprfSeed).length));
  },
  finalizeRequest(password, blind, response, serverIdentity = null, clientIdentity = null) {
    const r = fn.opaqueFinalize(u8(password), u8(password).length, u8(blind), u8(blind).length,
      u8(response), u8(response).length, optr(serverIdentity), olen(serverIdentity), optr(clientIdentity), olen(clientIdentity));
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.opaqueRecordFree(r); throw new Error(m); }
    const out = { record: b(r.record), exportKey: b(r.export_key) };
    fn.opaqueRecordFree(r);
    return out;
  },
  clientInit(password) {
    const r = fn.opaqueClientInit(u8(password), u8(password).length);
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.opaqueKe1Free(r); throw new Error(m); }
    const out = { ke1: b(r.ke1), clientState: b(r.client_state) };
    fn.opaqueKe1Free(r);
    return out;
  },
  serverRespond(context, serverPrivateKey, serverPublicKey, record, credentialIdentifier, oprfSeed, ke1, serverIdentity = null, clientIdentity = null) {
    const r = fn.opaqueServerRespond(u8(context), u8(context).length, u8(serverPrivateKey), u8(serverPrivateKey).length,
      u8(serverPublicKey), u8(serverPublicKey).length, u8(record), u8(record).length,
      u8(credentialIdentifier), u8(credentialIdentifier).length, u8(oprfSeed), u8(oprfSeed).length, u8(ke1), u8(ke1).length,
      optr(serverIdentity), olen(serverIdentity), optr(clientIdentity), olen(clientIdentity));
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.opaqueKe2Free(r); throw new Error(m); }
    const out = { ke2: b(r.ke2), serverState: b(r.server_state) };
    fn.opaqueKe2Free(r);
    return out;
  },
  /** Authenticates the server; throws on a wrong password / server auth failure. */
  clientFinish(clientState, ke2, context, serverIdentity = null, clientIdentity = null) {
    const r = fn.opaqueClientFinish(u8(clientState), u8(clientState).length, u8(ke2), u8(ke2).length,
      u8(context), u8(context).length, optr(serverIdentity), olen(serverIdentity), optr(clientIdentity), olen(clientIdentity));
    if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.opaqueKe3Free(r); throw new Error(m); }
    const out = { ke3: b(r.ke3), sessionKey: b(r.session_key), exportKey: b(r.export_key) };
    fn.opaqueKe3Free(r);
    return out;
  },
  serverFinish(serverState, ke3) {
    return consume(fn.opaqueServerFinish(u8(serverState), u8(serverState).length, u8(ke3), u8(ke3).length));
  },
};

/* Public envelope metadata (no secrets). */
function sealedInspect(envelope) {
  const i = fn.sealedInspect(u8(envelope), u8(envelope).length);
  if (!i.ok) throw new Error('cipherbird: unrecognizable sealed envelope');
  return {
    version: i.version, suite: i.suite, streaming: i.streaming === 1,
    fingerprint: Buffer.from(i.fingerprint), kemCiphertextLen: Number(i.kem_ciphertext_len),
  };
}
function sealedAddressedTo(envelope, recipientPublic) {
  return fn.sealedAddr(u8(envelope), u8(envelope).length, u8(recipientPublic), u8(recipientPublic).length) === 1;
}


/* Stateful RNGs, advanced steganography, composed carriers, FEC */

/** HMAC-DRBG (NIST SP 800-90A). Deterministic for a given seed. close() when done. */
class Drbg {
  constructor(handle) { this._h = handle; }
  /** Generate `n` (<= 65536) bytes, optionally mixing in `additional` for this call. */
  generate(n, additional = null) { return consume(fn.drbgGenerate(this._h, n, optr(additional), olen(additional))); }
  /** Reseed with fresh entropy plus optional additional input. */
  reseed(entropy, additional = null) {
    const r = fn.drbgReseed(this._h, u8(entropy), u8(entropy).length, optr(additional), olen(additional));
    if (r.ok !== 1) { const m = r.error ? koffi.decode(r.error, 'char', -1) : 'drbg reseed failed'; if (r.error) fn.strFree(r.error); throw new Error(m); }
  }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.drbgFree(this._h); this._h = null; } }
}

/** Fortuna-style entropy pool: accumulates events and heals after compromise. */
class Fortuna {
  constructor(handle) { this._h = handle; }
  /** Add an entropy event from logical source `sourceId` (0..255). Distinct sources must use distinct ids. */
  addEntropy(sourceId, data) { fn.fortunaAdd(this._h, sourceId, u8(data), u8(data).length); }
  /** Generate `n` bytes. Throws until the pool has reseeded at least once. */
  generate(n) { return consume(fn.fortunaGen(this._h, n)); }
  /** Force a reseed now. */
  reseed() { fn.fortunaReseed(this._h); }
  /** Reseed count; 0 means never seeded. */
  reseedCount() { return Number(fn.fortunaCount(this._h)); }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.fortunaFree(this._h); this._h = null; } }
}

const Rng = {
  /** Cryptographically-secure bytes straight from the OS CSPRNG: the right default. */
  bytes: (n) => consume(fn.random(n)),
  /** Instantiate an HMAC-DRBG from a caller-supplied seed. */
  drbg(entropy, { nonce = null, personalization = null } = {}) {
    const e = [null];
    const h = fn.drbgInstantiate(u8(entropy), u8(entropy).length, optr(nonce), olen(nonce),
                                 optr(personalization), olen(personalization), e);
    outErr(e);
    if (!h) throw new Error('cipherbird: drbg instantiate failed');
    return new Drbg(h);
  },
  /** Create a new, unseeded Fortuna pool. */
  fortuna() {
    const h = fn.fortunaNew();
    if (!h) throw new Error('cipherbird: fortuna alloc failed');
    return new Fortuna(h);
  },
};

/** Media formats reported by StegoAdvanced.inspect(). */
const MediaFormat = {
  0: 'ppmImage', 1: 'wavAudio', 2: 'crvfVideo', 3: 'bmpImage', 4: 'pngImage', 5: 'flacAudio',
  6: 'aviVideo', 7: 'gifImage', 8: 'jpegImage', 9: 'mp3Audio', 10: 'mp4Video', 255: 'unknown',
};

function checkOk(r, what) {
  if (r.ok !== 1) { const m = r.error ? koffi.decode(r.error, 'char', -1) : what; if (r.error) fn.strFree(r.error); throw new Error(m); }
}
function takeStr(ptr) { if (!ptr) return ''; const v = koffi.decode(ptr, 'char', -1); fn.strFree(ptr); return v; }
function throwIfErr(r) { if (r.error) { const m = koffi.decode(r.error, 'char', -1); fn.strFree(r.error); throw new Error(m); } }

const StegoAdvanced = {
  /** Embed under a key: placement is permuted, so without the key the bits cannot be located. */
  embedKeyed(coverPath, payload, outputPath, key) {
    checkOk(fn.stegoEmbedKeyed(coverPath, u8(payload), u8(payload).length, outputPath, u8(key), u8(key).length), 'stego embed_keyed failed');
  },
  /** Extract a keyed payload. Throws on the wrong key. */
  extractKeyed: (stegoPath, key) => consume(fn.stegoExtractKeyed(stegoPath, u8(key), u8(key).length)),
  /** AEAD-encrypt then hide: the one to reach for by default. */
  embedEncrypted(coverPath, plaintext, outputPath, masterKey) {
    checkOk(fn.stegoEmbedEncrypted(coverPath, u8(plaintext), u8(plaintext).length, outputPath, u8(masterKey), u8(masterKey).length), 'stego embed_encrypted failed');
  },
  /** Extract and decrypt. Fails closed on a wrong key or tampered carrier. */
  extractDecrypt: (stegoPath, masterKey) => consume(fn.stegoExtractDecrypt(stegoPath, u8(masterKey), u8(masterKey).length)),
  /** Structural validity and true format (not the extension). */
  inspect: (path) => inspectionOf(fn.stegoInspect(path)),
  /** Heuristic hidden-data probe. cipherbirdPayload true is conclusive; the statistics never prove absence. */
  detectHidden: (path) => hiddenReportOf(fn.stegoDetectHidden(path)),
  /** Digest of decoded content rather than file bytes: stable across re-encoding. */
  contentDigest: (path) => consume(fn.stegoContentDigest(path)),
};

function inspectionOf(r) {
  const detail = takeStr(r.detail);
  throwIfErr(r);
  return { parses: r.parses === 1, format: MediaFormat[r.format] ?? 'unknown', extensionMatches: r.ext_matches === 1,
           width: Number(r.width), height: Number(r.height), fileSize: Number(r.file_size), detail };
}

function hiddenReportOf(r) {
  const note = takeStr(r.note);
  throwIfErr(r);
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
    consume(fn.stegoEmbedBytes(u8(cover), u8(cover).length, format, u8(payload), u8(payload).length)),
  extract: (stego, format) => consume(fn.stegoExtractBytes(u8(stego), u8(stego).length, format)),
  capacity: (cover, format) => Number(fn.stegoCapacityBytes(u8(cover), u8(cover).length, format)),
  embedKeyed: (cover, format, payload, key) => consume(fn.stegoEmbedKeyedBytes(
    u8(cover), u8(cover).length, format, u8(payload), u8(payload).length, u8(key), u8(key).length)),
  extractKeyed: (stego, format, key) =>
    consume(fn.stegoExtractKeyedBytes(u8(stego), u8(stego).length, format, u8(key), u8(key).length)),
  embedEncrypted: (cover, format, plaintext, masterKey) => consume(fn.stegoEmbedEncryptedBytes(
    u8(cover), u8(cover).length, format, u8(plaintext), u8(plaintext).length, u8(masterKey), u8(masterKey).length)),
  extractDecrypt: (stego, format, masterKey) => consume(fn.stegoExtractDecryptBytes(
    u8(stego), u8(stego).length, format, u8(masterKey), u8(masterKey).length)),
  inspect: (bytes, format) => inspectionOf(fn.stegoInspectBytes(u8(bytes), u8(bytes).length, format)),
  contentDigest: (bytes) => consume(fn.stegoContentDigestBytes(u8(bytes), u8(bytes).length)),
  detectHidden: (bytes, format) => hiddenReportOf(fn.stegoDetectHiddenBytes(u8(bytes), u8(bytes).length, format)),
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
    const e = [null];
    const h = fn.entFromBytes(u8(bytes), u8(bytes).length, deterministic ? 1 : 0, minBitsPerByte, requireRct ? 1 : 0, e);
    return handleOut(h, e, 'entropy harvest');
  },
  health: (bytes, maxBytes, floor) => healthReportOf(fn.assessHealthBytes(u8(bytes), u8(bytes).length, maxBytes, floor)),
  key: (bytes) => consume(fn.keyFromBytes(u8(bytes), u8(bytes).length)),
  seal(bytes, plaintext, aad) {
    const e = [null];
    const pkt = fn.sealWithBytes(u8(bytes), u8(bytes).length, plaintext, aad, e);
    outErr(e);
    return pktFrom(pkt);
  },
  open: (bytes, packet, aad) => consume(fn.openWithBytes(u8(bytes), u8(bytes).length, pktTo(packet), aad)),
  suiteSeal: (pt, media, aad) => consume(fn.suiteSealWithMedia(...pairs(pt, media, aad))),
  suiteOpen: (env, media, aad) => consume(fn.suiteOpenWithMedia(...pairs(env, media, aad))),
  physicalSeal: (keyMedia, plaintext, aad, cover, format) =>
    consume(fn.physicalSealBytes(...pairs(keyMedia, plaintext, aad, cover), format)),
  physicalOpen: (keyMedia, aad, stego, format) => consume(fn.physicalOpenBytes(...pairs(keyMedia, aad, stego), format)),
  imageFactorSeal: (seed, image, plaintext, aad, cover, format) =>
    consume(fn.imageFactorSealBytes(...pairs(seed, image, plaintext, aad, cover), format)),
  imageFactorOpen: (seed, image, aad, stego, format) =>
    consume(fn.imageFactorOpenBytes(...pairs(seed, image, aad, stego), format)),
  hpkeStegoSeal(recipientPublic, plaintext, aad, info, cover, format) {
    const outEnc = {};
    const carrier = consume(fn.hpkeStegoSealBytes(...pairs(recipientPublic, plaintext, aad, info, cover), format, outEnc));
    return { enc: takeOutBuf(outEnc), carrier };
  },
  hpkeStegoOpen: (recipientSecret, enc, aad, info, stego, format) =>
    consume(fn.hpkeStegoOpenBytes(...pairs(recipientSecret, enc, aad, info, stego), format)),
};

/** SP 800-90B health assessment of a file's entropy: the calibrated report with every number behind the verdict and a summary. */
function assessFileHealth(path, maxBytes = 1 << 20, floorBitsPerByte = 1.0) {
  return assessFileHealthV2(path, maxBytes, floorBitsPerByte);
}

/** Forward error correction schemes. */
const FecScheme = { none: 0, repetition3: 1, repetition5: 2, hamming74: 3 };

const Composed = {
  /** FEC-encode before embedding when the carrier may be degraded in transit. */
  fecEncode: (data, scheme) => consume(fn.fecEncode(u8(data), u8(data).length, scheme)),
  /** FEC-decode, recovering `originalLength` bytes. */
  fecDecode: (data, scheme, originalLength) => consume(fn.fecDecode(u8(data), u8(data).length, scheme, originalLength)),
  /** Seal under a key derived from a key-media file, hidden in a separate cover. Both files are needed to open. */
  physicalSeal({ keyMediaPath, plaintext, coverPath, outputPath, aad = null }) {
    checkOk(fn.physicalSeal(keyMediaPath, u8(plaintext), u8(plaintext).length, optr(aad), olen(aad), coverPath, outputPath), 'physical seal failed');
  },
  /** Recover a physicalSeal message. */
  physicalOpen: ({ keyMediaPath, stegoPath, aad = null }) => consume(fn.physicalOpen(keyMediaPath, optr(aad), olen(aad), stegoPath)),
  /** Two factors: the OPRF secret (know) AND the exact reference image (have). */
  imageFactorSeal({ oprfSecretSeed, referenceImagePath, plaintext, coverPath, outputPath, aad = null }) {
    checkOk(fn.imageFactorSeal(u8(oprfSecretSeed), u8(oprfSecretSeed).length, referenceImagePath,
            u8(plaintext), u8(plaintext).length, optr(aad), olen(aad), coverPath, outputPath), 'image factor seal failed');
  },
  /** Recover an imageFactorSeal message. */
  imageFactorOpen: ({ oprfSecretSeed, referenceImagePath, stegoPath, aad = null }) =>
    consume(fn.imageFactorOpen(u8(oprfSecretSeed), u8(oprfSecretSeed).length, referenceImagePath, optr(aad), olen(aad), stegoPath)),
  /** Seal to an HPKE public key and hide it. Returns `enc`: transmit it alongside the carrier. */
  hpkeStegoSeal: ({ recipientPublic, plaintext, coverPath, outputPath, aad = null, info = null }) =>
    consume(fn.hpkeStegoSeal(u8(recipientPublic), u8(recipientPublic).length, u8(plaintext), u8(plaintext).length,
            optr(aad), olen(aad), optr(info), olen(info), coverPath, outputPath)),
  /** Open an hpkeStegoSeal carrier with the recipient secret and the `enc` value. */
  hpkeStegoOpen: ({ recipientSecret, enc, stegoPath, aad = null, info = null }) =>
    consume(fn.hpkeStegoOpen(u8(recipientSecret), u8(recipientSecret).length, u8(enc), u8(enc).length,
            optr(aad), olen(aad), optr(info), olen(info), stegoPath)),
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
    if (fn.b3Update(this._h, u8(data), u8(data).length) !== 1) throw new Error('cipherbird: blake3 update failed (closed or finalized?)');
  }
  /** Produce the digest; outLen 0 = 32 bytes, larger uses extendable output. No further updates afterwards. */
  finalize(outLen = 0) { return consume(fn.b3Finalize(this._h, outLen)); }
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
  writeMessage(payload = null) { return consume(fn.noiseWrite(this._h, optr(payload), olen(payload))); }
  /** Consume the peer's handshake message; returns its embedded payload. */
  readMessage(message) { return consume(fn.noiseRead(this._h, u8(message), u8(message).length)); }
  /** True once all three handshake messages are processed. */
  handshakeFinished() { return fn.noiseFinished(this._h) === 1; }
  /** 32-byte channel-binding value both sides agree on after the handshake. */
  handshakeHash() { return consume(fn.noiseHash(this._h)); }
  /** The peer's static X25519 public key learned in the handshake: pin it to stop MITM. */
  remoteStatic() { return consume(fn.noiseRemote(this._h)); }
  /** Derive the transport states (Noise Split). Throws if unfinished or already split. */
  split() { if (fn.noiseSplit(this._h) !== 1) throw new Error('cipherbird: noise split failed (handshake unfinished or already split)'); }
  /** Seal one transport record (after split). */
  encrypt(plaintext, ad = null) { return consume(fn.noiseEnc(this._h, u8(plaintext), u8(plaintext).length, optr(ad), olen(ad))); }
  /** Open the next record in sequence (after split). */
  decrypt(ciphertext, ad = null) { return consume(fn.noiseDec(this._h, u8(ciphertext), u8(ciphertext).length, optr(ad), olen(ad))); }
  /**
   * Open the record sent at `nonceCounter` WITHOUT advancing the session counter, so
   * several records can be opened at once. Caller's duty: use each sender counter
   * (from 0 per direction) at most once and reassemble in order: statelessly a
   * replay looks like a fresh record. Do not mix with encrypt/decrypt concurrently.
   * There is deliberately no explicit-nonce encrypt (nonce reuse leaks the key).
   */
  decryptAt(nonceCounter, ciphertext, ad = null) {
    return consume(fn.noiseDecAt(this._h, BigInt(nonceCounter), u8(ciphertext), u8(ciphertext).length, optr(ad), olen(ad)));
  }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.noiseFree(this._h); this._h = null; } }
}

/** Incremental BLAKE3; pass a 32-byte key for keyed (MAC) mode. */
function blake3Hasher(key = null) {
  if (key !== null && u8(key).length !== 32) throw new Error('cipherbird: BLAKE3 key must be exactly 32 bytes');
  const h = fn.b3Create(optr(key), olen(key));
  if (!h) throw new Error('cipherbird: blake3 hasher create failed (BLAKE3 not enabled?)');
  return new Blake3Hasher(h);
}

/** Create a Noise XX state from this side's X25519 keypair (see x25519Keygen). Both sides must use the same prologue. */
function noise(initiator, staticPublic, staticSecret, prologue = null) {
  if (u8(staticPublic).length !== 32 || u8(staticSecret).length !== 32) throw new Error('cipherbird: Noise static keys must be 32 bytes each');
  const h = fn.noiseCreate(initiator ? 1 : 0, u8(staticPublic), 32, u8(staticSecret), 32, optr(prologue), olen(prologue));
  if (!h) throw new Error('cipherbird: noise create failed');
  return new Noise(h);
}


/*
 * Everything below mirrors the Dart packages one to one: X-Wing, HPKE with a
 * chosen KEM, Suite v2, Session v2, live entropy, the calibrated health
 * report, keyring hardware slots and the FIPS profile.
 */

/* A handle-returning call with an _Out_ void** error slot. */
function handleOut(h, e, what) {
  outErr(e);
  if (!h) throw new Error(`cipherbird: ${what} failed`);
  return h;
}
function kemOut(r, e) {
  const ss = b(r.shared_secret), ct = b(r.ciphertext); fn.kemFree(r);
  outErr(e);
  return { ciphertext: ct, sharedSecret: ss };
}
function takeOutBuf(box) {
  const out = (box.data && Number(box.len) > 0)
    ? decodeBytes(box.data, Number(box.len)) : Buffer.alloc(0);
  fn.bufFree(box);
  return out;
}

/* X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem): public key 1216 bytes, secret key the 32-byte seed. */
const XWing = {
  keygen() { return kp(fn.xwKeygen()); },
  /** The key pair a 32-byte seed expands to. */
  keypairFromSeed(seed) {
    const s = seedOfLength(seed, (n) => n === 32, 'X-Wing seed must be 32 bytes');
    return requiredKp(fn.xwFromSeed(s, s.length), 'X-Wing');
  },
  /** Returns { ciphertext (1120 bytes), sharedSecret (32 bytes) }. */
  encapsulate(publicKey) {
    const e = [null];
    return kemOut(fn.xwEncaps(u8(publicKey), u8(publicKey).length, e), e);
  },
  decapsulate(ciphertext, secretKey) {
    return consume(fn.xwDecaps(u8(ciphertext), u8(ciphertext).length, u8(secretKey), u8(secretKey).length));
  },
};

/* HPKE with a selectable KEM; values are the IANA HPKE KEM identifiers. */
const HpkeKem = { DhkemX25519: 0x0020, MlKem768: 0x0041, XWing: 0x647A };
Hpke.Kem = HpkeKem;
/** Whether this build offers `kem`. */
Hpke.kemAvailable = (kem) => fn.hpkeKemAvail(kem) === 1;
Hpke.keygenKem = (kem) => kp(fn.hpkeKeygenKem(kem));
Hpke.deriveKeyPairKem = (kem, ikm) => kp(fn.hpkeDeriveKem(kem, u8(ikm), u8(ikm).length));
/** Sender key schedule with a chosen KEM. PQ KEMs support base and psk modes. opts: { psk, pskId, skS }. */
Hpke.setupSKem = (kem, kdf, aead, mode, recipientPublic, info, opts = {}) => {
  const encBox = {}; const e = [null];
  const h = fn.hpkeSetupSKem(kem, kdf, aead, mode, u8(recipientPublic), u8(recipientPublic).length,
    u8(info), u8(info).length, optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId),
    optr(opts.skS), olen(opts.skS), encBox, e);
  handleOut(h, e, 'hpke setup_s');
  return { enc: takeOutBuf(encBox), context: new HpkeContext(h) };
};
/** Receiver key schedule with a chosen KEM. opts: { psk, pskId, pkS }. */
Hpke.setupRKem = (kem, kdf, aead, mode, enc, recipientSecret, info, opts = {}) => {
  const e = [null];
  const h = fn.hpkeSetupRKem(kem, kdf, aead, mode, u8(enc), u8(enc).length,
    u8(recipientSecret), u8(recipientSecret).length, u8(info), u8(info).length,
    optr(opts.psk), olen(opts.psk), optr(opts.pskId), olen(opts.pskId), optr(opts.pkS), olen(opts.pkS), e);
  return new HpkeContext(handleOut(h, e, 'hpke setup_r'));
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
  return consume(fn.suite2Seal(u8(plaintext), u8(plaintext).length, u8(recipientKemPublic), u8(recipientKemPublic).length,
    u8(signerSigSecret), u8(signerSigSecret).length, optr(aad), olen(aad), suite));
}
/** Open an envelope; fails unless the signature over this recipient, ciphertext and aad verifies. */
function suite2Open(envelope, recipientKemSecret, recipientKemPublic, signerSigPublic, aad = null) {
  return consume(fn.suite2Open(u8(envelope), u8(envelope).length, u8(recipientKemSecret), u8(recipientKemSecret).length,
    u8(recipientKemPublic), u8(recipientKemPublic).length, u8(signerSigPublic), u8(signerSigPublic).length, optr(aad), olen(aad)));
}
/** The suite id of a v2 envelope, or 0 when it is not one. */
function suite2SuiteOf(envelope) { return fn.suite2SuiteOf(u8(envelope), u8(envelope).length); }

/*
 * Session v2: the X-Wing forward-secret ratchet behind an authenticated
 * handshake. Identities are hybridSigKeygen pairs. Stateful; close() when done.
 */
class Session2 {
  constructor(handle) { this._h = handle; }
  /** Responder: publicKey is the signed prekey bundle to publish, secretKey the 32-byte X-Wing seed to keep. */
  static generatePrekey(responderSigSecret) {
    return kp(fn.sess2GenPrekey(u8(responderSigSecret), u8(responderSigSecret).length));
  }
  /** The X-Wing public key inside a bundle, after its signature verified against the responder identity. */
  static verifyPrekey(bundle, responderSigPublic) {
    return consume(fn.sess2VerifyPrekey(u8(bundle), u8(bundle).length, u8(responderSigPublic), u8(responderSigPublic).length));
  }
  /** The initiator identity a handshake claims, before verification. Look the expected identity up with it; never trust it. */
  static claimedInitiator(handshake) {
    return consume(fn.sess2Claimed(u8(handshake), u8(handshake).length));
  }
  /** Initiator: verify the bundle, key to it and sign the handshake with the initiator identity. */
  static initiate(bundle, responderSigPublic, initiatorSigPublic, initiatorSigSecret) {
    const e = [null];
    const h = fn.sess2Initiate(u8(bundle), u8(bundle).length, u8(responderSigPublic), u8(responderSigPublic).length,
      u8(initiatorSigPublic), u8(initiatorSigPublic).length, u8(initiatorSigSecret), u8(initiatorSigSecret).length, e);
    return new Session2(handleOut(h, e, 'session2 initiate'));
  }
  /** Responder: accept a handshake only from expectedInitiatorSigPublic. */
  static accept(handshake, bundle, prekeySecret, responderSigPublic, responderSigSecret, expectedInitiatorSigPublic) {
    const e = [null];
    const h = fn.sess2Accept(u8(handshake), u8(handshake).length, u8(bundle), u8(bundle).length,
      u8(prekeySecret), u8(prekeySecret).length, u8(responderSigPublic), u8(responderSigPublic).length,
      u8(responderSigSecret), u8(responderSigSecret).length,
      u8(expectedInitiatorSigPublic), u8(expectedInitiatorSigPublic).length, e);
    return new Session2(handleOut(h, e, 'session2 accept'));
  }
  /** The handshake message to send to the responder (Session2.accept). Empty on a responder. */
  handshake() { return consume(fn.sess2Handshake(this._h)); }
  encrypt(plaintext, aad = null) {
    return consume(fn.sess2Encrypt(this._h, u8(plaintext), u8(plaintext).length, optr(aad), olen(aad)));
  }
  decrypt(message, aad = null) {
    return consume(fn.sess2Decrypt(this._h, u8(message), u8(message).length, optr(aad), olen(aad)));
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
    const r = fn.liveFeed(this._h, u8(chunk), u8(chunk).length, sourceId);
    throwIfErr(r);
    return {
      accepted: r.accepted === 1, creditedBits: r.credited_bits, creditedBitsTotal: r.credited_bits_total,
      ready: r.ready === 1, minEntropyPerByte: r.min_entropy_per_byte, longestRun: Number(r.longest_run),
      rctCutoff: Number(r.rct_cutoff), rctPassed: r.rct_passed === 1, aptPassed: r.apt_passed === 1,
      reason: takeStr(r.reason),
    };
  }
  /** Draw `n` bytes (at most 65536). Throws until the first seed is earned. */
  generate(n) { return consume(fn.liveGenerate(this._h, n)); }
  /** Counters, credit and the last verdict. */
  status() {
    const s = fn.liveStatus(this._h);
    throwIfErr(s);
    return {
      chunksFed: Number(s.chunks_fed), chunksAccepted: Number(s.chunks_accepted), chunksRejected: Number(s.chunks_rejected),
      bytesFed: Number(s.bytes_fed), reseeds: Number(s.reseeds), creditedBitsTotal: s.credited_bits_total,
      creditedBitsSinceReseed: s.credited_bits_since_reseed, minCreditedBits: s.min_credited_bits, ready: s.ready === 1,
      lastMinEntropyPerByte: s.last_min_entropy_per_byte, lastLongestRun: Number(s.last_longest_run),
      lastRctCutoff: Number(s.last_rct_cutoff), lastReason: takeStr(s.last_reason),
    };
  }
  /** Release the native handle. Idempotent. */
  close() { if (this._h) { fn.liveFree(this._h); this._h = null; } }
}
/** A LiveEntropy source under a policy: chunks below minBitsPerByte of min-entropy are not credited, nor, with requireRct, chunks that fail the repetition-count test; the generator seeds after minCreditedBits. */
function liveEntropy({ minBitsPerByte = 1.0, requireRct = true, minCreditedBits = 256 } = {}) {
  const e = [null];
  const h = fn.liveNew(minBitsPerByte, requireRct ? 1 : 0, minCreditedBits, e);
  return new LiveEntropy(handleOut(h, e, 'live entropy'));
}
Rng.live = liveEntropy;

/** The full SP 800-90B verdict for a file with every number behind it and a one-line-per-signal summary. */
function assessFileHealthV2(path, maxBytes = 1 << 20, floorBitsPerByte = 1.0) {
  return healthReportOf(fn.assessFileHealth2(path, maxBytes, floorBitsPerByte));
}
/** The calibrated health report as a plain object; throws when it carries an error. */
function healthReportOf(r) {
  throwIfErr(r);
  return {
    minEntropyPerByte: r.min_entropy_per_byte, mcvBitsPerByte: r.mcv_bits_per_byte, markovBitsPerByte: r.markov_bits_per_byte,
    floorBitsPerByte: r.floor_bits_per_byte, sampleBytes: Number(r.sample_bytes), longestRun: Number(r.longest_run),
    rctCutoff: Number(r.rct_cutoff), maxWindowCount: Number(r.max_window_count), aptCutoff: Number(r.apt_cutoff),
    aptWindow: Number(r.apt_window), rctPassed: r.rct_passed === 1, aptPassed: r.apt_passed === 1, summary: takeStr(r.summary),
    get healthy() { return this.rctPassed && this.aptPassed; },
  };
}
/** Harvest like entropyFromFile (or the deterministic variant) under a policy: the file is refused below minBitsPerByte of min-entropy (0 accepts any file) and, with requireRct, when it fails the repetition-count test. */
function entropyFromFileWithPolicy(path, { deterministic = false, minBitsPerByte = 1.0, requireRct = true } = {}) {
  const e = [null];
  const h = fn.entFromFilePolicy(path, deterministic ? 1 : 0, minBitsPerByte, requireRct ? 1 : 0, e);
  return handleOut(h, e, 'entropy harvest');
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
function keyringAddHardwareSlot(kr, keyId) { return consume(fn.krAddHw(kr, u8(keyId), u8(keyId).length)); }
function keyringSetHardwareBlob(kr, index, blob) { return fn.krSetHwBlob(kr, index, u8(blob), u8(blob).length) === 1; }
/** Slot type at `index`: 0 passphrase, 1 device, 2 hardware; -1 for a bad index. */
function keyringSlotType(kr, index) { return fn.krSlotType(kr, index); }
/** Key id and module-wrapped factor of the hardware slot at `index`. */
function keyringHardwareSlot(kr, index) {
  const outId = {}; const outBlob = {};
  if (fn.krHwSlot(kr, index, outId, outBlob) !== 1) throw new Error(`cipherbird: slot ${index} is not a hardware slot`);
  return { keyId: takeOutBuf(outId), blob: takeOutBuf(outBlob) };
}
function keyringUnlockWithHardware(kr, index, factor) { return consume(fn.krUnlockHw(kr, index, u8(factor), u8(factor).length)); }

/*
 * FIPS profile: everything here runs inside the OpenSSL FIPS Provider when the
 * engine was built with CIPHERBIRD_PROFILE=fips; otherwise Fips.available() is
 * false and every call throws.
 */
const FipsHash = Object.freeze({ Sha256: 0, Sha384: 1, Sha512: 2, Sha3_256: 3 });
const strOf = (p) => (p ? koffi.decode(p, 'char', -1) : '');

/** A key envelope ("FKR1"): a 32-byte master secret wrapped by up to 16 passphrase (PBKDF2-SHA256) or key-factor (HKDF-SHA256) slots under AES-256-GCM. Adding a slot needs an unlocked envelope. close() when done. */
class FipsEnvelope {
  constructor(handle) { this._h = handle; }
  /** Add a passphrase slot; iterations at least 1000. */
  addPassphraseSlot(passphrase, iterations = 600000) {
    checkOk(fn.fipsEnvAddPw(this._h, u8(passphrase), u8(passphrase).length, iterations), 'fips envelope add passphrase slot failed');
  }
  /** Add a key-factor slot; factor at least 32 bytes. */
  addKeySlot(factor) { checkOk(fn.fipsEnvAddKey(this._h, u8(factor), u8(factor).length), 'fips envelope add key slot failed'); }
  unlockWithPassphrase(passphrase) { return consume(fn.fipsEnvUnlockPw(this._h, u8(passphrase), u8(passphrase).length)); }
  unlockWithKey(factor) { return consume(fn.fipsEnvUnlockKey(this._h, u8(factor), u8(factor).length)); }
  removeSlot(index) { checkOk(fn.fipsEnvRemove(this._h, index), 'fips envelope remove slot failed'); }
  get slotCount() { return Number(fn.fipsEnvCount(this._h)); }
  /** The "FKR1" blob to store. */
  serialise() { return consume(fn.fipsEnvSer(this._h)); }
  close() { if (this._h) { fn.fipsEnvFree(this._h); this._h = null; } }
}

const Fips = {
  Hash: FipsHash,
  /** Whether the loaded engine is the fips profile. */
  available: () => fn.fipsAvailable() === 1,
  /** Load the validated module from moduleDir with the OpenSSL config at configFile, run its self tests and enter approved mode. Null falls back to CIPHERBIRD_FIPS_MODULE_DIR and CIPHERBIRD_FIPS_CONFIG. */
  init({ moduleDir = null, configFile = null } = {}) { checkOk(fn.fipsInit(moduleDir, configFile), 'fips init failed'); },
  /** The provider state in this process. */
  status() {
    const s = fn.fipsStatus();
    const out = {
      loaded: s.loaded === 1, selfTestsPassed: s.self_tests_passed === 1, approvedMode: s.approved_mode === 1,
      providerName: strOf(s.provider_name), providerVersion: strOf(s.provider_version),
      moduleDirectory: strOf(s.module_directory), configFile: strOf(s.config_file),
    };
    fn.fipsStatusFree(s);
    return out;
  },
  digest: (hash, data) => consume(fn.fipsDigest(hash, u8(data), u8(data).length)),
  /** HMAC of data under key (at least 14 bytes). */
  hmac: (hash, key, data) => consume(fn.fipsHmac(hash, u8(key), u8(key).length, u8(data), u8(data).length)),
  /** Constant-time HMAC check. */
  hmacVerify: (hash, key, data, tag) => fn.fipsHmacVerify(hash, u8(key), u8(key).length, u8(data), u8(data).length, u8(tag), u8(tag).length) === 1,
  /** HKDF extract-and-expand (SP 800-56C r2). */
  hkdf: (hash, ikm, outLen = 32, { salt = null, info = null } = {}) =>
    consume(fn.fipsHkdf(hash, u8(ikm), u8(ikm).length, optr(salt), olen(salt), optr(info), olen(info), outLen)),
  /** PBKDF2 (SP 800-132): salt at least 16 bytes, iterations at least 1000, output at least 14 bytes. */
  pbkdf2: (hash, password, salt, { iterations = 600000, outLen = 32 } = {}) =>
    consume(fn.fipsPbkdf2(hash, u8(password), u8(password).length, u8(salt), u8(salt).length, iterations, outLen)),
  /** Bytes from the module's CTR_DRBG. */
  random: (n) => consume(fn.fipsRandom(n)),
  /** AES-256-GCM with the IV built inside the module: wire = iv(12) | ciphertext | tag(16). */
  aesGcmEncrypt: (key, plaintext, aad = null) =>
    consume(fn.fipsAesGcmEnc(u8(key), u8(key).length, u8(plaintext), u8(plaintext).length, optr(aad), olen(aad))),
  /** Decrypt a wire blob; any failure is "authentication failed". */
  aesGcmDecrypt: (key, wire, aad = null) =>
    consume(fn.fipsAesGcmDec(u8(key), u8(key).length, u8(wire), u8(wire).length, optr(aad), olen(aad))),
  /** P-256: public key 65 bytes uncompressed, private key 32 bytes. */
  p256Keygen: () => kp(fn.fipsP256Keygen()),
  /** ECDH shared secret (32 bytes). */
  p256Ecdh: (privateKey, peerPublic) => consume(fn.fipsP256Ecdh(u8(privateKey), u8(privateKey).length, u8(peerPublic), u8(peerPublic).length)),
  /** ECDSA with SHA-256, DER signature. */
  p256Sign: (privateKey, message) => consume(fn.fipsP256Sign(u8(privateKey), u8(privateKey).length, u8(message), u8(message).length)),
  p256Verify: (publicKey, message, signature) =>
    fn.fipsP256Verify(u8(publicKey), u8(publicKey).length, u8(message), u8(message).length, u8(signature), u8(signature).length) === 1,
  /** The public point of a private scalar, computed by libcrypto outside the module boundary. */
  p256PublicKey: (privateKey) => consume(fn.fipsP256Pub(u8(privateKey), u8(privateKey).length)),
  /** One-shot HPKE base mode, DHKEM(P-256) + HKDF-SHA256 + AES-256-GCM. Returns { enc, ciphertext }. */
  hpkeP256Seal(recipientPublic, plaintext, { info = null, aad = null } = {}) {
    const encBox = {};
    const ciphertext = consume(fn.fipsHpkeSeal(u8(recipientPublic), u8(recipientPublic).length, optr(info), olen(info),
      optr(aad), olen(aad), u8(plaintext), u8(plaintext).length, encBox));
    return { enc: takeOutBuf(encBox), ciphertext };
  },
  hpkeP256Open: (enc, recipientSecret, recipientPublic, ciphertext, { info = null, aad = null } = {}) =>
    consume(fn.fipsHpkeOpen(u8(enc), u8(enc).length, u8(recipientSecret), u8(recipientSecret).length,
      u8(recipientPublic), u8(recipientPublic).length, optr(info), olen(info), optr(aad), olen(aad), u8(ciphertext), u8(ciphertext).length)),
  /** A fresh envelope with a module-generated master secret and no slots. */
  envelopeCreate() { const e = [null]; return new FipsEnvelope(handleOut(fn.fipsEnvCreate(e), e, 'fips envelope create')); },
  /** A stored envelope; unlock it before adding slots. */
  envelopeDeserialise(blob) {
    const e = [null];
    return new FipsEnvelope(handleOut(fn.fipsEnvDeser(u8(blob), u8(blob).length, e), e, 'fips envelope deserialise'));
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
function tokenError(rc, what) {
  if (rc === TokenStatus.invalid) return new Error(`cipherbird: invalid ${what} token`);
  if (rc === TokenStatus.argument) return new RangeError(`cipherbird: ${what} argument out of range`);
  if (rc === TokenStatus.unavailable) return new Error(`cipherbird: ${what} is not available in this build profile`);
  if (rc === TokenStatus.format) return new Error(`cipherbird: unknown token format ${what}`);
  return new Error(`cipherbird: ${what} backend failure`);
}
function sealToken(lenFn, encFn, what, key, msg, footer, implicit) {
  const n = Number(lenFn(olen(msg), olen(footer)));
  if (n === 0) throw tokenError(TokenStatus.argument, what);
  const out = Buffer.alloc(n);
  const outLen = [0];
  const rc = encFn(out, n, outLen, u8(key), u8(key).length, optr(msg), olen(msg), optr(footer), olen(footer), optr(implicit), olen(implicit));
  if (rc !== TokenStatus.ok) throw tokenError(rc, what);
  return out.subarray(0, Number(outLen[0])).toString('latin1');
}
function openToken(capFn, decFn, what, token, key, footer, implicit) {
  const t = Buffer.from(String(token), 'latin1');
  const cap = Number(capFn(t.length));
  if (cap === 0) throw tokenError(TokenStatus.invalid, what);
  const out = Buffer.alloc(cap);
  const outLen = [0];
  const rc = decFn(out, cap, outLen, t, t.length, u8(key), u8(key).length, optr(footer), olen(footer), optr(implicit), olen(implicit));
  if (rc !== TokenStatus.ok) { out.fill(0); throw tokenError(rc, what); }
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
    const n = Number(fn.tokenFormats(null, 0));
    const out = Buffer.alloc(n);
    if (Number(fn.tokenFormats(out, n)) !== n) throw tokenError(TokenStatus.internal, 'token table');
    return JSON.parse(out.toString('utf8'));
  },
  /** Exact token length for a payload and footer; 0 for an unknown or unavailable format or a length out of range. */
  issueLen: (format, payloadLen, footerLen = 0) => Number(fn.tokenIssueLen(String(format), payloadLen, footerLen)),
  /** Output capacity accept needs for a token of tokenLen bytes; 0 for an unknown or unavailable format or a length no valid token has. */
  acceptCap: (format, tokenLen) => Number(fn.tokenAcceptCap(String(format), tokenLen)),
  /** A fresh key: {secretKey, publicKey} with publicKey null for a local format. */
  keygen(format) {
    const secret = Buffer.alloc(4096), pub = Buffer.alloc(1984);
    const a = [0], b = [0];
    const rc = fn.tokenKeygen(String(format), secret, secret.length, a, pub, pub.length, b);
    if (rc !== TokenStatus.ok) { secret.fill(0); throw tokenError(rc, String(format)); }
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
    if (rc !== TokenStatus.ok) throw tokenError(rc, what);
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
    if (rc !== TokenStatus.ok) { out.fill(0); throw tokenError(rc, what); }
    if (cap === 0) throw tokenError(TokenStatus.invalid, what);
    return Buffer.from(out.subarray(0, Number(outLen[0])));
  },
  /** The header of a token as a format name, UNVERIFIED; '' when the text has no header of the known shape. Nothing it says is trusted until accept succeeds with that format. */
  peekFormat(token) {
    const t = tokenText(token);
    if (t.length === 0) return '';
    const n = Number(fn.tokenPeekFormat(t, t.length, null, 0));
    if (n === 0) return '';
    const out = Buffer.alloc(n);
    fn.tokenPeekFormat(t, t.length, out, n);
    return out.toString('latin1');
  },
  /** The decoded footer of a token, UNVERIFIED, for choosing a key by its id; null when the token has no footer. The footer accept compares is the caller's expectedFooter, never this one. */
  peekFooter(token) {
    const t = tokenText(token);
    const out = Buffer.alloc(t.length);
    const outLen = [0];
    const rc = fn.tokenPeekFooter(t, t.length, t.length ? out : null, t.length, outLen);
    if (rc !== TokenStatus.ok) throw tokenError(rc, 'token');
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
  return consume(fn.blake2bKeyed(optr(msg), olen(msg), optr(key), olen(key), outLen));
}
/** blake2bKeyed written into `out`, whose length selects the digest length; returns `out`. */
function blake2bKeyedInto(out, msg, key = null) {
  const rc = fn.blake2bKeyedInto(out, out.length, optr(msg), olen(msg), optr(key), olen(key));
  if (rc !== TokenStatus.ok) throw tokenError(rc, 'BLAKE2b');
  return out;
}

/*
 * zstd decompression. Resolved on first use rather than with the table above,
 * so an engine built before cipherbird_zstd_decompress existed still loads.
 */
const ZstdRefusal = Object.freeze({
  malformed: -2, tooLarge: -3, noContentSize: -4, trailingData: -5, frameCount: -6, dictionary: -7,
});
const ZstdFlags = Object.freeze({ oneFrame: 1, requireContentSize: 2 });
let _zstd = null;
function zstdNative() {
  ensureLoaded();
  if (!_zstd) _zstd = _lib.func('int cipherbird_zstd_decompress(uint8_t*, size_t, size_t, uint32_t, _Out_ CryptoBuffer*)');
  return _zstd;
}
/** A zstd input the engine refused; `refusal` is a key of ZstdRefusal and `code` its engine return code. */
class ZstdError extends Error {
  constructor(code) {
    const refusal = Object.keys(ZstdRefusal).find((k) => ZstdRefusal[k] === code);
    super(refusal ? `cipherbird: zstd input refused: ${refusal}` : `cipherbird: zstd decompression failed with code ${code}`);
    this.name = 'ZstdError';
    this.code = code;
    this.refusal = refusal || null;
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
  const rc = zstdNative()(optr(src), olen(src), maxOutput, flags, box);
  if (rc !== 0) throw new ZstdError(rc);
  return takeOutBuf(box);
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
  init() { if (fn.init() !== 0) throw new Error('cipherbird: init failed'); },
  version: () => fn.version(),
  /** The path of the engine this package loads: CIPHERBIRD_LIBRARY, else the bundled one. */
  libraryPath: resolveLibPath,
  /** The engine's C ABI version: major in the high 16 bits, minor in the low 16. */
  abiVersion: () => fn.abiVersion(),
  /** The raw CIPHERBIRD_FEATURE_* bits of the engine. */
  featureBits: () => fn.features() >>> 0,
  /** The names of the EngineFeature families the engine was built with. */
  features: () => {
    const bits = fn.features() >>> 0;
    return Object.keys(EngineFeature).filter((k) => ((bits & EngineFeature[k]) >>> 0) !== 0);
  },
  randomBytes: (n) => consume(fn.random(n)),

  sha256: (m) => consume(fn.sha256(u8(m), u8(m).length)),
  sha512: (m) => consume(fn.sha512(u8(m), u8(m).length)),
  blake2b: (m, key = null) => consume(fn.blake2b(u8(m), u8(m).length, key ? u8(key) : null, key ? u8(key).length : 0)),
  blake3: (m, len = 32) => consume(fn.blake3(u8(m), u8(m).length, len)),
  hmacSha256: (m, key) => consume(fn.hmac256(u8(m), u8(m).length, u8(key), u8(key).length)),
  hmacSha256Verify: (m, mac, key) => fn.hmac256v(u8(m), u8(m).length, u8(mac), u8(mac).length, u8(key), u8(key).length) === 1,
  argon2idHashStr: (pw, ops = 2, mem = 67108864) => withPassword(pw, (z) => consume(fn.argonHashZ(z, ops, mem)).toString('latin1').replace(/\0+$/, '')),
  argon2idVerifyStr: (pw, phc) => withPassword(pw, (z) => fn.argonVerifyZ(z, phc) === 1),

  symKeygen: () => consume(fn.symKeygen()),
  xchacha20Encrypt: (pt, key, aad = null) => consume(fn.xEnc(u8(pt), u8(pt).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  xchacha20Decrypt: (ct, key, aad = null) => consume(fn.xDec(u8(ct), u8(ct).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  aes256gcmAvailable: () => fn.aesAvail() === 1,
  aes256gcmEncrypt: (pt, key, aad = null) => consume(fn.aesEnc(u8(pt), u8(pt).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  aes256gcmDecrypt: (ct, key, aad = null) => consume(fn.aesDec(u8(ct), u8(ct).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),

  ed25519Keygen: () => kp(fn.edKeygen()),
  ed25519Sign: (m, sk) => consume(fn.edSign(u8(m), u8(m).length, u8(sk), u8(sk).length)),
  ed25519Verify: (m, sig, pk) => fn.edVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length) === 1,
  x25519Keygen: () => kp(fn.xKeygen()),
  x25519SharedSecret: (sk, pk) => consume(fn.xShared(u8(sk), u8(sk).length, u8(pk), u8(pk).length)),

  /* Post-quantum */
  mlKemKeygen: (level = 1) => kp(fn.kemKeygen(level)),
  mlKemEncapsulate(pk, level = 1) {
    const e = [null]; const r = fn.kemEncaps(u8(pk), u8(pk).length, level, e);
    const ss = b(r.shared_secret), ct = b(r.ciphertext); fn.kemFree(r);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    return { ciphertext: ct, sharedSecret: ss };
  },
  mlKemDecapsulate: (ct, sk, level = 1) => consume(fn.kemDecaps(u8(ct), u8(ct).length, u8(sk), u8(sk).length, level)),

  /* Hybrid X25519 + ML-KEM-768 */
  hybridKemKeygen: () => kp(fn.hyKeygen()),
  hybridKemEncapsulate(pk) {
    const e = [null]; const r = fn.hyEncaps(u8(pk), u8(pk).length, e);
    const ss = b(r.shared_secret), ct = b(r.ciphertext); fn.kemFree(r);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    return { ciphertext: ct, sharedSecret: ss };
  },
  hybridKemDecapsulate: (ct, sk) => consume(fn.hyDecaps(u8(ct), u8(ct).length, u8(sk), u8(sk).length)),

  /* X25519 + sntrup761 hybrid KEM (defense-in-diversity; NTRU Prime family). */
  sntrupX25519Keygen: () => kp(fn.snKeygen()),
  sntrupX25519Encapsulate(pk) {
    const e = [null]; const r = fn.snEncaps(u8(pk), u8(pk).length, e);
    const ss = b(r.shared_secret), ct = b(r.ciphertext); fn.kemFree(r);
    if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); }
    return { ciphertext: ct, sharedSecret: ss };
  },
  sntrupX25519Decapsulate: (ct, sk) => consume(fn.snDecaps(u8(ct), u8(ct).length, u8(sk), u8(sk).length)),

  blsKeygen: () => kp(fn.blsKeygen()),
  blsSign: (m, sk) => consume(fn.blsSign(u8(m), u8(m).length, u8(sk), u8(sk).length)),
  blsVerify: (m, sig, pk) => fn.blsVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length) === 1,

  /* Keyring */
  keyringCreate: () => fn.krCreate(),
  keyringAddDeviceSlot: (kr, factor) => fn.krAddDev(kr, u8(factor), u8(factor).length) === 1,
  keyringAddPassphraseSlot: (kr, pw, kdf = 0) => withPassword(pw, (z) => fn.krAddPwZ(kr, z, kdf) === 1),
  keyringSlotCount: (kr) => Number(fn.krCount(kr)),
  keyringSerialise: (kr) => consume(fn.krSer(kr)),
  keyringDeserialise(blob) { const e = [null]; const kr = fn.krDeser(u8(blob), u8(blob).length, e); if (e[0]) { const m = koffi.decode(e[0], 'char', -1); fn.strFree(e[0]); throw new Error(m); } return kr; },
  keyringUnlockWithDevice: (kr, factor) => consume(fn.krUnlockDev(kr, u8(factor), u8(factor).length)),
  keyringUnlockWithPassphrase: (kr, pw) => withPassword(pw, (z) => consume(fn.krUnlockPwZ(kr, z))),
  keyringRemoveSlot: (kr, index) => fn.krRemove(kr, index) === 1,
  keyringFree: (kr) => fn.krFree(kr),

  /* Hash / KDF extras */
  blake3Keyed: (m, key, len = 32) => consume(fn.blake3Keyed(u8(m), u8(m).length, u8(key), u8(key).length, len)),
  blake3DeriveKey: (ctx, ikm, len = 32) => consume(fn.blake3Derive(ctx, u8(ikm), u8(ikm).length, len)),
  hmacSha512: (m, key) => consume(fn.hmac512(u8(m), u8(m).length, u8(key), u8(key).length)),
  hmacSha512Verify: (m, mac, key) => fn.hmac512v(u8(m), u8(m).length, u8(mac), u8(mac).length, u8(key), u8(key).length) === 1,
  /** One-shot HKDF: extract + expand to `outLen` bytes. */
  hkdfDerive: (ikm, { salt = null, info = null, outLen = 32 } = {}) =>
    consume(fn.hkdf(u8(ikm), u8(ikm).length, salt ? u8(salt) : null, salt ? u8(salt).length : 0,
                    info ? u8(info) : null, info ? u8(info).length : 0, outLen)),
  hkdfExtract: (ikm, salt = null) => consume(fn.hkdfExtract(salt ? u8(salt) : null, salt ? u8(salt).length : 0, u8(ikm), u8(ikm).length)),
  hkdfExpand: (prk, info = null, len = 32) => consume(fn.hkdfExpand(u8(prk), u8(prk).length, info ? u8(info) : null, info ? u8(info).length : 0, len)),
  argon2idDerive: (pw, salt, keyLen = 32, ops = 2, mem = 67108864) => withPassword(pw, (z) => consume(fn.argonDeriveZ(z, u8(salt), u8(salt).length, keyLen, ops, mem))),

  /* Committing AEAD + streaming */
  committingEncrypt: (pt, key, aad = null) => consume(fn.cmtEnc(u8(pt), u8(pt).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  committingDecrypt: (ct, key, aad = null) => consume(fn.cmtDec(u8(ct), u8(ct).length, u8(key), u8(key).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  streamEncryptorCreate: (key) => fn.streamEncCreate(u8(key)),
  streamEncHeader: (h) => consume(fn.streamEncHeader(h)),
  streamEncPush: (h, pt, tag = 0) => consume(fn.streamEncPush(h, u8(pt), u8(pt).length, tag)),
  streamEncFree: (h) => fn.streamEncFree(h),
  streamDecryptorCreate: (key, hdr) => fn.streamDecCreate(u8(key), u8(hdr)),
  streamDecPull(h, ct) { const tag = Buffer.alloc(1); const out = consume(fn.streamDecPull(h, u8(ct), u8(ct).length, tag)); return { plaintext: out, tag: tag[0] }; },
  streamDecFree: (h) => fn.streamDecFree(h),

  /* Asymmetric extras */
  ed25519KeygenFromSeed: (seed) => kp(fn.edKeygenSeed(u8(seed), u8(seed).length)),
  secureEqual: (a, c) => fn.secureEqual(u8(a), u8(a).length, u8(c), u8(c).length) === 1,

  /* Post-quantum: SLH-DSA (level 0/1/2 = 128/192/256; hashFamily 0=SHA2,1=SHAKE) + hybrid sig */
  slhDsaKeygen: (level = 0, hashFamily = 0) => kp(fn.slhKeygen(level, hashFamily)),
  slhDsaSign: (m, sk, level = 0, hashFamily = 0) => consume(fn.slhSign(u8(m), u8(m).length, u8(sk), u8(sk).length, level, hashFamily)),
  slhDsaVerify: (m, sig, pk, level = 0, hashFamily = 0) => fn.slhVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length, level, hashFamily) === 1,
  hybridSigKeygen: () => kp(fn.hsKeygen()),
  hybridSigSign: (m, sk) => consume(fn.hsSign(u8(m), u8(m).length, u8(sk), u8(sk).length)),
  hybridSigVerify: (m, sig, pk) => fn.hsVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length) === 1,

  /* BLS extras */
  blsKeygenFromIkm(ikm) {
    const m = seedOfLength(ikm, (n) => n >= 32, 'BLS keygen IKM must be at least 32 bytes');
    return requiredKp(fn.blsKeygenIkm(m, m.length), 'BLS');
  },
  blsAggregate(sigs) { const arr = sigs.map(u8); return consume(fn.blsAgg(arr, arr.map((s) => s.length), arr.length)); },
  blsAggregateVerify(msgs, pks, agg) { const m = msgs.map(u8), p = pks.map(u8); return fn.blsAggVerify(m, m.map((x) => x.length), p, p.map((x) => x.length), m.length, u8(agg), u8(agg).length) === 1; },

  /* Vault + packet serialisation */
  vaultCreate: (masterKey, kdf = 0) => fn.vCreate(u8(masterKey), u8(masterKey).length, kdf),
  vaultFromEntropy: (h, kdf = 0) => fn.vFromEntropy(h, kdf),
  vaultPublicKey: (v) => consume(fn.vPubKey(v)),
  vaultSeal(v, pt, aad = '') { const e = [null]; const p = fn.vSeal(v, u8(pt), u8(pt).length, aad, e); outErr(e); return pktFrom(p); },
  vaultOpen: (v, pkt, aad = '') => consume(fn.vOpen(v, pktTo(pkt), aad)),
  vaultSealBoosted(v, pt, aad, boost) { const e = [null]; const p = fn.vSealBoost(v, u8(pt), u8(pt).length, aad, boost, e); outErr(e); return pktFrom(p); },
  vaultOpenBoosted: (v, pkt, aad, boost) => consume(fn.vOpenBoost(v, pktTo(pkt), aad, boost)),
  vaultFree: (v) => fn.vFree(v),
  packetSerialise: (pkt) => consume(fn.pktSer(pktTo(pkt))),
  packetDeserialise(data) { const e = [null]; const p = fn.pktDeser(u8(data), u8(data).length, e); outErr(e); return pktFrom(p); },

  /* Asymmetric vault */
  asymBundleGenerate: () => bundle(fn.asymBundleGen()),
  asymVaultSeal(sender, recipientBoxPub, pt, aad = '') { const e = [null]; const p = fn.asymVSeal(bundleToC(sender), u8(recipientBoxPub), u8(recipientBoxPub).length, u8(pt), u8(pt).length, aad, e); outErr(e); return pktFrom(p); },
  asymVaultOpen: (pkt, recipient, senderSignPub, aad = '') => consume(fn.asymVOpen(pktTo(pkt), bundleToC(recipient), u8(senderSignPub), u8(senderSignPub).length, aad)),

  /* Media entropy */
  entropyFromFile(p) { const e = [null]; const h = fn.entFromFile(p, e); outErr(e); return h; },
  entropyFromFileDeterministic(p) { const e = [null]; const h = fn.entFromFileDet(p, e); outErr(e); return h; },
  entropyFromFiles(paths) { const e = [null]; const h = fn.entFromFiles(paths, paths.length, e); outErr(e); return h; },
  entropyFromFilesDeterministic(paths) { const e = [null]; const h = fn.entFromFilesDet(paths, paths.length, e); outErr(e); return h; },
  entropyDeriveAll: (h) => derived(fn.entDeriveAll(h)),
  entropySymmetricKey: (h) => consume(fn.entSymKey(h)),
  entropyRaw: (h) => consume(fn.entRaw(h)),
  entropyBoost: (h) => consume(fn.entBoost(h)),
  entropyInfo(h) { const i = fn.entInfo(h); const out = { path: i.path ? koffi.decode(i.path, 'char', -1) : '', fileSize: Number(i.file_size), chunksRead: Number(i.chunks_read), entropyBits: i.entropy_bits }; fn.entInfoFree(i); return out; },
  entropyRefresh: (h) => fn.entRefresh(h),
  entropyAsymBundle(h) { const e = [null]; const bd = fn.entAsymBundle(h, e); outErr(e); return bundle(bd); },
  entropyFree: (h) => fn.entFree(h),
  keyFromFile: (p) => consume(fn.keyFromFile(p)),
  sealFromFile(p, plaintext, aad = '') { const e = [null]; const pkt = fn.sealFromFile(p, plaintext, aad, e); outErr(e); return pktFrom(pkt); },
  openFromFile: (p, pkt, aad = '') => consume(fn.openFromFile(p, pktTo(pkt), aad)),

  /* EVM / Bitcoin interop */
  keccak256: (m) => consume(fn.keccak(u8(m), u8(m).length)),
  ripemd160: (m) => consume(fn.ripemd(u8(m), u8(m).length)),
  secp256k1Keygen: () => kp(fn.secpKeygen()),
  secp256k1Pubkey: (sk, compressed = false) => consume(fn.secpPub(u8(sk), u8(sk).length, compressed ? 1 : 0)),
  secp256k1Sign: (digest32, sk) => consume(fn.secpSign(u8(digest32), u8(sk), u8(sk).length)),
  secp256k1Verify: (digest32, sig, pk) => fn.secpVerify(u8(digest32), u8(sig), u8(sig).length, u8(pk), u8(pk).length) === 1,
  secp256k1Recover: (digest32, sig65) => consume(fn.secpRecover(u8(digest32), u8(sig65))),
  /* P-256 ECDSA with SHA-256 (ES256). Secret key 32 bytes, public key 65 bytes uncompressed, signature 64 bytes r || s. */
  p256Available: () => fn.p256Available() !== 0,
  p256DeterministicNonces: () => fn.p256Available() === 2,
  p256GenerateKey: () => p256Pair(kp(fn.p256Keygen())),
  p256PublicKey: (sk) => consume(fn.p256Pub(u8(sk), u8(sk).length)),
  p256Sign: (sk, message) => consume(fn.p256Sign(u8(sk), u8(sk).length, optr(message), olen(message))),
  p256Verify: (pk, message, signature) => olen(pk) !== 0 && olen(signature) !== 0 &&
    fn.p256Verify(u8(pk), u8(pk).length, optr(message), olen(message), u8(signature), u8(signature).length) === 1,
  p256PrivateKeyFromPkcs8: (der) => p256Split(consume(fn.p256Pkcs8Der(optr(der), olen(der)))),
  p256PrivateKeyFromPem: (pem) => { const t = typeof pem === 'string' ? Buffer.from(pem, 'latin1') : pem; return p256Split(consume(fn.p256Pkcs8Pem(optr(t), olen(t)))); },

  /* Steganography */
  stegoEmbed(coverPath, payload, outputPath) { const r = fn.stegoEmbed(coverPath, u8(payload), u8(payload).length, outputPath); if (r.ok !== 1) { const m = r.error ? koffi.decode(r.error, 'char', -1) : 'stego embed failed'; if (r.error) fn.strFree(r.error); throw new Error(m); } },
  stegoExtract: (stegoPath) => consume(fn.stegoExtract(stegoPath)),
  stegoCapacity: (coverPath) => Number(fn.stegoCapacity(coverPath)),

  /* MolecularVault: max-assurance layered encryption */
  molecularSeal: (pt, passphrase, aad = null, ops = 0, mem = 0) => withPassword(passphrase, (z) => consume(fn.molSealZ(u8(pt), u8(pt).length, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0, ops, mem))),
  molecularOpen: (env, passphrase, aad = null) => withPassword(passphrase, (z) => consume(fn.molOpenZ(u8(env), u8(env).length, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0))),
  molecularSealWithKey: (pt, masterKey, aad = null) => consume(fn.molSealKey(u8(pt), u8(pt).length, u8(masterKey), u8(masterKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  molecularOpenWithKey: (env, masterKey, aad = null) => consume(fn.molOpenKey(u8(env), u8(env).length, u8(masterKey), u8(masterKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),

  /*
   * Suite: one-call advanced combinations (needs OpenSSL + PQ)
   * Post-quantum message: hybrid X25519+ML-KEM-768 -> MolecularVault.
   */
  suiteSealPq: (pt, recipientKemPublic, aad = null) => consume(fn.suiteSealPq(u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  /* sntrup761 hybrid variant; suiteOpenPq auto-detects the KEM from the envelope. */
  suiteSealPqSntrup: (pt, recipientKemPublic, aad = null) => consume(fn.suiteSealPqSntrup(u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteOpenPq: (env, recipientKemSecret, aad = null) => consume(fn.suiteOpenPq(u8(env), u8(env).length, u8(recipientKemSecret), u8(recipientKemSecret).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  /* Flagship: PQ confidentiality + PQ signature authenticity (verified auth-first). */
  suiteSealSignedPq: (pt, recipientKemPublic, signerSigSecret, aad = null) => consume(fn.suiteSealSignedPq(u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, u8(signerSigSecret), u8(signerSigSecret).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteSealSignedPqSntrup: (pt, recipientKemPublic, signerSigSecret, aad = null) => consume(fn.suiteSealSignedPqSntrup(u8(pt), u8(pt).length, u8(recipientKemPublic), u8(recipientKemPublic).length, u8(signerSigSecret), u8(signerSigSecret).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteOpenSignedPq: (env, recipientKemSecret, signerSigPublic, aad = null) => consume(fn.suiteOpenSignedPq(u8(env), u8(env).length, u8(recipientKemSecret), u8(recipientKemSecret).length, u8(signerSigPublic), u8(signerSigPublic).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  /* File-as-key: deterministic media entropy from `path` derives the master. */
  /** suiteSealWithFile with the key media as bytes: the same bytes as a file derive the same master. */
  suiteSealWithMedia: (pt, keyMedia, aad = null) => MediaBytes.suiteSeal(pt, keyMedia, aad),
  /** suiteOpenWithFile with the key media as bytes. */
  suiteOpenWithMedia: (env, keyMedia, aad = null) => MediaBytes.suiteOpen(env, keyMedia, aad),
  suiteSealWithFile: (pt, path, aad = null) => consume(fn.suiteSealWithFile(u8(pt), u8(pt).length, path, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteOpenWithFile: (env, path, aad = null) => consume(fn.suiteOpenWithFile(u8(env), u8(env).length, path, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  /* Keyring-guarded (kr from keyringCreate()/keyringDeserialise()). */
  suiteSealWithKeyringDevice: (pt, kr, factorKey, aad = null) => consume(fn.suiteSealKrDev(u8(pt), u8(pt).length, kr, u8(factorKey), u8(factorKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteOpenWithKeyringDevice: (env, kr, factorKey, aad = null) => consume(fn.suiteOpenKrDev(u8(env), u8(env).length, kr, u8(factorKey), u8(factorKey).length, aad ? u8(aad) : null, aad ? u8(aad).length : 0)),
  suiteSealWithKeyringPassphrase: (pt, kr, passphrase, aad = null) => withPassword(passphrase, (z) => consume(fn.suiteSealKrPwZ(u8(pt), u8(pt).length, kr, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0))),
  suiteOpenWithKeyringPassphrase: (env, kr, passphrase, aad = null) => withPassword(passphrase, (z) => consume(fn.suiteOpenKrPwZ(u8(env), u8(env).length, kr, z, aad ? u8(aad) : null, aad ? u8(aad).length : 0))),
  /* EVM address (20 bytes) from a 65-byte uncompressed secp256k1 public key. */
  suiteEvmAddress: (secp256k1PublicKey) => consume(fn.suiteEvmAddr(u8(secp256k1PublicKey), u8(secp256k1PublicKey).length)),
  /* Threshold (k-of-n): returns { envelope, shares:[record,...] }; open with any k. */
  suiteSealThreshold(pt, n, k, aad = null) {
    const outShares = {};
    const env = consume(fn.suiteSealThr(u8(pt), u8(pt).length, n, k, aad ? u8(aad) : null, aad ? u8(aad).length : 0, outShares));
    const blob = (outShares.data && Number(outShares.len) > 0)
      ? decodeBytes(outShares.data, Number(outShares.len)) : Buffer.alloc(0);
    fn.bufFree(outShares);
    return { envelope: env, shares: splitShareRecords(blob) };
  },
  suiteOpenThreshold(env, shares, aad = null) {
    const blob = Buffer.concat(shares.map(u8));
    return consume(fn.suiteOpenThr(u8(env), u8(env).length, blob, blob.length, aad ? u8(aad) : null, aad ? u8(aad).length : 0));
  },

  /* Box and sealed box (X25519 + XSalsa20-Poly1305). */
  boxKeygen: () => kp(fn.boxKeygen()),
  boxEncrypt: (pt, recipientPub, senderSec) => consume(fn.boxEnc(u8(pt), u8(pt).length, u8(recipientPub), u8(recipientPub).length, u8(senderSec), u8(senderSec).length)),
  boxDecrypt: (ct, senderPub, recipientSec) => consume(fn.boxDec(u8(ct), u8(ct).length, u8(senderPub), u8(senderPub).length, u8(recipientSec), u8(recipientSec).length)),
  sealedboxEncrypt: (pt, recipientPub) => consume(fn.sealEnc(u8(pt), u8(pt).length, u8(recipientPub), u8(recipientPub).length)),
  sealedboxDecrypt: (ct, recipientPub, recipientSec) => consume(fn.sealDec(u8(ct), u8(ct).length, u8(recipientPub), u8(recipientPub).length, u8(recipientSec), u8(recipientSec).length)),

  /* ML-DSA (FIPS 204); level 0=44, 1=65, 2=87. */
  mlDsaKeygen: (level = 1) => kp(fn.dsaKeygen(level)),
  mlDsaSign: (m, sk, level = 1) => consume(fn.dsaSign(u8(m), u8(m).length, u8(sk), u8(sk).length, level)),
  mlDsaVerify: (m, sig, pk, level = 1) => fn.dsaVerify(u8(m), u8(m).length, u8(sig), u8(sig).length, u8(pk), u8(pk).length, level) === 1,

  /* SecretStream on a list of chunks: the last chunk carries the FINAL tag. */
  streamEncrypt(key, chunks) {
    const h = fn.streamEncCreate(u8(key));
    if (!h) throw new Error('cipherbird: stream encryptor create failed');
    try {
      const header = consume(fn.streamEncHeader(h));
      const out = chunks.map((c, i) => consume(fn.streamEncPush(h, u8(c), u8(c).length, i === chunks.length - 1 ? 3 : 0)));
      return { header, chunks: out };
    } finally { fn.streamEncFree(h); }
  },
  streamDecrypt(key, header, chunks) {
    const h = fn.streamDecCreate(u8(key), u8(header));
    if (!h) throw new Error('cipherbird: stream decryptor create failed');
    try {
      return chunks.map((c) => { const tag = Buffer.alloc(1); return consume(fn.streamDecPull(h, u8(c), u8(c).length, tag)); });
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
