part of '../cipher_bird.dart';

/// Argon2id cost preset of the vault and of keyring passphrase slots.
///
/// Argon2id makes every guess at the master key cost an attacker the same
/// memory and time it costs you on each seal and open. Keep it on whenever
/// the key comes from something guessable; [withoutArgon2] is only for a
/// master key that is already a random key of at least 32 bytes. A packet
/// opens only with the preset it was sealed with.
enum KdfPreset {
  /// Argon2id with 64 MiB on every seal and open: about 0.07 s on an Apple
  /// M3 Max, several times longer on a phone.
  interactive(0),

  /// Argon2id with 1 GiB on every seal and open: about 1.8 s on an Apple
  /// M3 Max. For keys guarding data at rest.
  sensitive(1),

  /// No per-message Argon2id: keyed BLAKE2b, under a microsecond and no
  /// extra memory. The vault refuses it for master keys under 32 bytes and
  /// keyring passphrase slots refuse it, since it adds no guessing cost.
  withoutArgon2(2);

  const KdfPreset(this.value);

  /// Wire value passed to the C ABI.
  final int value;
}
