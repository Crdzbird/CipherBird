import 'dart:async';

import 'package:cipherbird_benchmark/src/budget.dart';
import 'package:cipherbird_benchmark/src/sample.dart';

/// The last output of a timed synchronous call, kept so that no call can
/// be optimised away.
Object? lastOutput;

/// Times the awaited [op] under [budget].
Future<Sample> measureAsync(Future<void> Function() op, Budget budget) =>
    _measure((n) async {
      final clock = Stopwatch()..start();
      for (var i = 0; i < n; i++) {
        await op();
      }
      return clock.elapsedTicks;
    }, budget);

/// Times the synchronous [op] under [budget], keeping its output.
Future<Sample> measureSync(Object? Function() op, Budget budget) =>
    _measure((n) {
      final clock = Stopwatch()..start();
      Object? out;
      for (var i = 0; i < n; i++) {
        out = op();
      }
      final ticks = clock.elapsedTicks;
      lastOutput = out;
      return ticks;
    }, budget);

Future<Sample> _measure(
  FutureOr<int> Function(int iters) batch,
  Budget budget,
) async {
  final warmupTicks = _ticks(budget.warmup);
  var n = 1;
  var ticks = await batch(n);
  var spent = ticks;
  while (spent < warmupTicks) {
    n *= 2;
    ticks = await batch(n);
    spent += ticks;
  }
  final perOp = ticks / n;
  final target = _ticks(budget.measure) / 10;
  final iters = perOp <= 0 ? n : (target / perOp).floor().clamp(1, 1000000000);
  final measureTicks = _ticks(budget.measure);
  final perBatch = <double>[];
  var elapsed = 0;
  while (elapsed < measureTicks || perBatch.length < 5) {
    final t = await batch(iters);
    elapsed += t;
    perBatch.add(t * 1e9 / Stopwatch().frequency / iters);
  }
  return Sample(iters: iters, nsPerOp: _median(perBatch));
}

int _ticks(Duration d) => d.inMicroseconds * Stopwatch().frequency ~/ 1000000;

double _median(List<double> values) {
  final sorted = [...values]..sort();
  final mid = sorted.length ~/ 2;
  return sorted.length.isOdd
      ? sorted[mid]
      : (sorted[mid - 1] + sorted[mid]) / 2;
}
