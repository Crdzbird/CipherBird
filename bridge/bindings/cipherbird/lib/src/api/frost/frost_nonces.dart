part of '../../cipher_bird.dart';

/// A participant's secret round-1 nonces (never share these).
final class FrostNonces {
  /// The secret hiding nonce.
  final Uint8List hiding;

  /// The secret binding nonce.
  final Uint8List binding;

  /// Holds a participant's two nonces; use them for one signature only.
  FrostNonces(this.hiding, this.binding);
}
