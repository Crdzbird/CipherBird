part of '../cipher_bird.dart';

/// Domain-grouped entry points into the full CipherBird surface.
extension CipherBirdNamespaces on CipherBird {
  /// Hashes, MACs, password hashing and HKDF.
  HashApi get hash => HashApi._(this);

  /// Authenticated symmetric encryption, incl. committing and streaming modes.
  AeadApi get aead => AeadApi._(this);

  /// X25519 key exchange, Ed25519 signing, boxes and sealed boxes.
  AsymApi get asym => AsymApi._(this);

  /// BLS12-381 signing, verification and aggregation.
  BlsApi get bls => BlsApi._(this);

  /// Layered vaults: Vault, asymmetric Vault and MolecularVault.
  VaultApi get vault => VaultApi._(this);

  /// Envelope encryption with revocable device and passphrase slots.
  KeyringApi get keyring => KeyringApi._(this);

  /// Media-derived entropy and entropy-source health.
  EntropyApi get entropy => EntropyApi._(this);

  /// Steganographic embedding, extraction and carrier diagnostics.
  StegoApi get stego => StegoApi._(this);

  /// Carriers that combine encryption with concealment, plus FEC.
  ComposedApi get composed => ComposedApi._(this);

  /// EVM and Bitcoin interop primitives.
  ChainApi get chain => ChainApi._(this);

  /// One-call composed recipes (PQ seal, threshold, file-keyed, keyring-backed).
  SuiteApi get suite => SuiteApi._(this);

  /// Flagship / Fortress sealed messaging.
  SealedApi get sealed => SealedApi._(this);

  /// Forward-secret ratcheting sessions.
  SessionApi get session => SessionApi._(this);

  /// FROST t-of-n threshold signatures.
  FrostApi get frost => FrostApi._(this);

  /// HPKE (RFC 9180) hybrid public-key encryption.
  HpkeApi get hpke => HpkeApi._(this);

  /// ECVRF (RFC 9381) verifiable random function.
  EcvrfApi get ecvrf => EcvrfApi._(this);

  /// BBS anonymous credentials: selective disclosure, pseudonyms, blind issuance.
  BbsApi get bbs => BbsApi._(this);

  /// Oblivious pseudorandom function (RFC 9497).
  OprfApi get oprf => OprfApi._(this);

  /// OPAQUE password-authenticated key exchange.
  OpaqueApi get opaque => OpaqueApi._(this);

  /// Random bytes and explicitly-seeded generators.
  RngApi get rng => RngApi._(this);

  /// Post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA and hybrids).
  PqApi get pq => PqApi._(this);

  /// Noise XX secure channel.
  NoiseApi get channel => NoiseApi._(this);

  /// PASETO v4.local and the cb1 tokens.
  TokenApi get tokens => TokenApi._(this);
}
