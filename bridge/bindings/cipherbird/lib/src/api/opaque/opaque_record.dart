part of '../../cipher_bird.dart';

/// OPAQUE registration record (store server-side) + export key.
final class OpaqueRecord {
  /// The registration record the server stores for this user.
  final Uint8List record;

  /// The client's export key for application use.
  final Uint8List exportKey;

  /// Holds the record and the export key.
  OpaqueRecord(this.record, this.exportKey);
}
