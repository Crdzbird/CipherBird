import 'package:cipherbird_benchmark/src/budget.dart';
import 'package:cipherbird_benchmark/src/measure.dart';
import 'package:cipherbird_benchmark/src/sample.dart';

/// One bench/README.md operation of one library, ready to be timed.
final class Probe {
  /// A probe whose [time] measures [lib] performing [op] on [size] bytes.
  const factory Probe({
    required String lib,
    required String op,
    required int size,
    required Future<Sample> Function(Budget budget) time,
  }) = Probe._;

  const Probe._({
    required this.lib,
    required this.op,
    required this.size,
    required this.time,
  });

  /// The library's record name.
  final String lib;

  /// The bench/README.md operation name.
  final String op;

  /// The message size in bytes, 0 for fixed-size operations.
  final int size;

  /// Measures the operation under a budget.
  final Future<Sample> Function(Budget budget) time;
}

/// A probe of a synchronous call.
Probe syncProbe(String lib, String op, int size, Object? Function() run) =>
    Probe(lib: lib, op: op, size: size, time: (b) => measureSync(run, b));

/// A probe of a Future-returning call, awaited each time.
Probe asyncProbe(
  String lib,
  String op,
  int size,
  Future<void> Function() run,
) => Probe(lib: lib, op: op, size: size, time: (b) => measureAsync(run, b));
