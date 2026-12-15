import 'dart:convert';
import 'dart:io';

import 'package:cipherbird_benchmark/cipherbird_benchmark.dart';
import 'package:cipherbird_benchmark/jsonl.dart';
import 'package:cipherbird_dart/cipherbird_dart.dart';

/// Prints the comparison table. `--emit-json <file>` also stores the
/// reference figures (operations per second by row) so a later run can
/// compare against them with `--previous <file> --previous-label <name>`;
/// without `--previous` the published 1.1.0 figures are used. `--no-bank`
/// skips the 1.2.0 rows, for measuring an engine that predates them.
/// `--emit-jsonl <file>` checks every library first, then times the
/// bench/README.md operations the table lacks and writes the matching
/// table cells and those as bench/README.md JSON lines. `--quick` times
/// each cell for about 0.1 s instead of the full 0.2 s warm-up and 1 s.
Future<void> main(List<String> args) async {
  String? option(String name) {
    final i = args.indexOf(name);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
  }

  await CipherBird.preload();
  final budget = args.contains('--quick') ? Budget.quick : Budget.full;
  final jsonl = option('--emit-jsonl');
  if (jsonl != null) {
    await selfCheck(CipherBird.instance, stderr.writeln);
  }
  final previousPath = option('--previous');
  final previous = previousPath == null
      ? previousNative
      : (jsonDecode(File(previousPath).readAsStringSync())
                as Map<String, Object?>)
            .map((k, v) => MapEntry(k, (v! as num).toDouble()));
  final table = await runSuite(
    CipherBird.instance,
    label: 'cipherbird (native)',
    log: stderr.writeln,
    previous: previous,
    previousLabel: option('--previous-label') ?? '1.1.0',
    bank: !args.contains('--no-bank'),
    budget: budget,
  );
  stdout
    ..write(table.render())
    ..write('\n')
    ..write(renderTimeSummary(table));
  final emit = option('--emit-json');
  if (emit != null) {
    File(emit).writeAsStringSync(jsonEncode(table.referenceFigures));
  }
  if (jsonl != null) {
    await emitJsonl(
      jsonl,
      CipherBird.instance,
      table,
      budget: budget,
      log: stderr.writeln,
    );
  }
}
