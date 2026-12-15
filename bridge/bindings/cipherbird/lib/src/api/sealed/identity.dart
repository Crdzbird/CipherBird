part of '../../cipher_bird.dart';

/// A party's keypairs - recipient (KEM) for receiving, sender (signature) for
/// signing. The config/setup handle for the sealed-messaging API.
final class Identity {
  /// The engine this identity seals and opens with.
  final CipherBird lib;

  /// The sealed-messaging tier the keys belong to.
  final SealedTier tier;

  /// The public key others seal to.
  final Uint8List recipientPublic;

  /// The secret key that opens messages sealed to [recipientPublic].
  final Uint8List recipientSecret;

  /// The public key others verify this party's messages with.
  final Uint8List senderPublic;

  /// The secret key this party signs its messages with.
  final Uint8List senderSecret;

  /// Rebuilds an identity from stored keys; `newIdentity` makes fresh ones.
  Identity(
    this.lib,
    this.tier,
    this.recipientPublic,
    this.recipientSecret,
    this.senderPublic,
    this.senderSecret,
  );

  /// Seals [plaintext] to [recipientPublic], signed by this identity.
  Uint8List seal(
    Uint8List plaintext,
    Uint8List recipientPublic, {
    Uint8List? aad,
    Uint8List? purpose,
  }) => lib.sealedSeal(
    tier,
    plaintext,
    recipientPublic,
    senderSecret,
    aad: aad,
    purpose: purpose,
  );

  /// Opens [envelope] sealed to this identity by [senderPublic].
  Uint8List open(
    Uint8List envelope,
    Uint8List senderPublic, {
    Uint8List? aad,
    Uint8List? purpose,
  }) => lib.sealedOpen(
    tier,
    envelope,
    recipientSecret,
    recipientPublic,
    senderPublic,
    aad: aad,
    purpose: purpose,
  );

  /// Starts a sealed stream to [recipientPublic]; close it when done.
  SealedStreamSealer newStreamSealer(
    Uint8List recipientPublic, {
    Uint8List? purpose,
  }) => lib.sealedSealerBegin(
    tier,
    recipientPublic,
    senderSecret,
    purpose: purpose,
  );

  /// Starts opening a stream from [senderPublic]; close it when done.
  SealedStreamOpener newStreamOpener(
    Uint8List preamble,
    Uint8List senderPublic, {
    Uint8List? purpose,
  }) => lib.sealedOpenerBegin(
    tier,
    preamble,
    recipientSecret,
    recipientPublic,
    senderPublic,
    purpose: purpose,
  );
}
