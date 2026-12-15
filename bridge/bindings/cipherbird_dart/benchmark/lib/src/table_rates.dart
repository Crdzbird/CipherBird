import 'package:cipherbird_benchmark/src/benchmark_table.dart';

/// Operations per second by row, derived from the table's measurements.
extension TableRates on BenchmarkTable {
  /// Rates by row for the time summary, null where a cell has none.
  List<(String, List<double?>)> get measurements => [
    for (final (name, row) in samples)
      (name, [for (final s in row) s?.opsPerSecond]),
  ];
}
