part of '../../cipher_bird.dart';

/// Sender-side HPKE result: the KEM encapsulation plus the sender context.
final class HpkeSender {
  /// The KEM encapsulation to send to the recipient.
  final Uint8List enc;

  /// The sender context that seals messages; close it when done.
  final HpkeContext context;

  /// Pairs the encapsulation with its context.
  HpkeSender(this.enc, this.context);
}
