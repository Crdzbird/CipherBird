import 'dart:convert';

import 'package:cipherbird_benchmark/src/sample.dart';

/// One measurement as a bench/README.md record: the library, the README
/// operation and size, and the [sample] taken.
final class BenchRecord {
  /// A record of [lib] performing [op] on [size] bytes.
  const factory BenchRecord({
    required String lib,
    required String op,
    required int size,
    required Sample sample,
  }) = BenchRecord._;

  const BenchRecord._({
    required this.lib,
    required this.op,
    required this.size,
    required this.sample,
  });

  /// The library's record name: cipherbird, pointycastle, cryptography or
  /// crypto.
  final String lib;

  /// The bench/README.md operation name.
  final String op;

  /// The message size in bytes, 0 for fixed-size operations.
  final int size;

  /// The measurement.
  final Sample sample;

  /// The JSON line of this record for harness `dart`.
  String toJsonLine({required String version, required String notes}) =>
      jsonEncode({
        'harness': 'dart',
        'lang': 'dart',
        'lib': lib,
        'lib_version': version,
        'op': op,
        'size': size,
        'iters': sample.iters,
        'ns_per_op': _round(sample.nsPerOp),
        'mb_per_s': size == 0 ? null : _round(size / sample.nsPerOp * 1000),
        'notes': notes,
      });

  static double _round(double v) => double.parse(v.toStringAsFixed(1));
}
