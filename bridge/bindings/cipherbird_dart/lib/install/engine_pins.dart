/// The SHA-256 pins of a release's desktop engines.
library;

/// The SHA-256 of every desktop engine of a release, as listed in the
/// package's `desktop_engines.sha256` (`<hex>  <asset>` per line).
final class EnginePins {
  /// The pins in [text].
  factory EnginePins.parse(String text) {
    final pins = <String, String>{};
    for (final line in text.split('\n')) {
      final fields = line.trim().split(RegExp(r'\s+'));
      if (fields.length == 2 && RegExp(r'^[0-9a-f]{64}$').hasMatch(fields[0])) {
        pins[fields[1]] = fields[0];
      }
    }
    return EnginePins._(pins);
  }

  const EnginePins._(this._pins);

  final Map<String, String> _pins;

  /// The pinned SHA-256 of [asset] in lowercase hex, or null when the
  /// package pins none.
  String? sha256Of(String asset) => _pins[asset];
}
