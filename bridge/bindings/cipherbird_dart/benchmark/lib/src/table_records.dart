import 'package:cipherbird_benchmark/src/bench_record.dart';
import 'package:cipherbird_benchmark/src/benchmark_table.dart';
import 'package:cipherbird_benchmark/src/table_ops.dart';

/// The records of every table cell whose operation matches a
/// bench/README.md operation exactly, per [tableOps].
List<BenchRecord> tableRecords(BenchmarkTable table) => [
  for (final (name, samples) in table.samples)
    for (var i = 0; i < samples.length; i++)
      if (tableOps[name]?[i] case (final op, final size)?)
        if (samples[i] case final sample?)
          BenchRecord(lib: tableLibs[i], op: op, size: size, sample: sample),
];
