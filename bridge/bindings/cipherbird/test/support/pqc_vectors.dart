import 'dart:io';
import 'dart:typed_data';

/// The NIST ACVP vectors of tests/vectors/pqc_kat_vectors.hpp, the file the
/// C++ suite and the Android device tests read.
final class PqcVectors {
  const PqcVectors(this._header);

  /// Reads the header from the repository checkout.
  factory PqcVectors.fromRepository() => PqcVectors(
    File('../../../tests/vectors/pqc_kat_vectors.hpp').readAsStringSync(),
  );

  final String _header;

  /// The entries of one `inline constexpr ... name[] = { ... };` array: per
  /// test case its leading fields (tc, verdict) and its hex strings in order.
  List<(List<String>, List<Uint8List>)> table(String name) {
    final start = _header.indexOf(' $name[] = {');
    if (start < 0) {
      throw StateError('no $name in pqc_kat_vectors.hpp');
    }
    final end = _header.indexOf('\n};', start);
    final body = _header.substring(_header.indexOf('{', start) + 1, end);
    final entries = body
        .split(RegExp(r'\n\s*\{'))
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty);
    final strings = RegExp('"([0-9A-Fa-f]*)"');
    return [
      for (final e in entries)
        (
          e.split('"').first.split(',').map((f) => f.trim()).toList(),
          [for (final m in strings.allMatches(e)) hex(m.group(1)!)],
        ),
    ];
  }

  /// Decodes lower or upper case hex.
  static Uint8List hex(String s) => Uint8List.fromList(
    List.generate(
      s.length ~/ 2,
      (i) => int.parse(s.substring(2 * i, 2 * i + 2), radix: 16),
    ),
  );
}
