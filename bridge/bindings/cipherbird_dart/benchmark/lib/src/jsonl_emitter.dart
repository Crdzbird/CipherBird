import 'dart:io';

import 'package:cipherbird_benchmark/src/aead_probes.dart';
import 'package:cipherbird_benchmark/src/argon_probes.dart';
import 'package:cipherbird_benchmark/src/bench_record.dart';
import 'package:cipherbird_benchmark/src/benchmark_table.dart';
import 'package:cipherbird_benchmark/src/budget.dart';
import 'package:cipherbird_benchmark/src/ecdsa_probes.dart';
import 'package:cipherbird_benchmark/src/flows/flow_probes.dart';
import 'package:cipherbird_benchmark/src/hash_probes.dart';
import 'package:cipherbird_benchmark/src/lib_notes.dart';
import 'package:cipherbird_benchmark/src/lib_versions.dart';
import 'package:cipherbird_benchmark/src/sig_probes.dart';
import 'package:cipherbird_benchmark/src/table_records.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';

/// Times the bench/README.md operations the [table] does not cover, then
/// writes the table's matching cells and those measurements to [path] as
/// bench/README.md JSON lines (harness `dart`), replacing the file.
Future<void> emitJsonl(
  String path,
  CipherBird lib,
  BenchmarkTable table, {
  required Budget budget,
  required void Function(String line) log,
}) async {
  final probes = [
    ...hashProbes(lib),
    ...aeadProbes(lib),
    ...await edProbes(lib),
    ...ecdsaProbes(lib),
    ...argonProbes(lib),
    ...await flowProbes(lib),
  ];
  final measured = <BenchRecord>[];
  for (final p in probes) {
    final sample = await p.time(budget);
    log('${p.lib} ${p.op} ${p.size}: ${sample.nsPerOp.toStringAsFixed(1)} ns');
    measured.add(
      BenchRecord(lib: p.lib, op: p.op, size: p.size, sample: sample),
    );
  }
  final versions = await loadedVersions();
  final engine = lib.version();
  String line(BenchRecord r, {required bool fromTable}) => r.toJsonLine(
    version: versions[r.lib] ?? 'unknown',
    notes: notesFor(r.lib, r.op, engine: engine, fromTable: fromTable),
  );
  final out = StringBuffer();
  for (final r in tableRecords(table)) {
    out.writeln(line(r, fromTable: true));
  }
  for (final r in measured) {
    out.writeln(line(r, fromTable: false));
  }
  await File(path).writeAsString(out.toString());
  log('wrote ${tableRecords(table).length + measured.length} records to $path');
}
