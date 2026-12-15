/// Formats a throughput figure for a payload of [size] bytes.
String megabytesPerSecond(double ops, int size) =>
    '${(ops * size / (1 << 20)).toStringAsFixed(0)} MB/s';

/// Formats an operations-per-second figure.
String operationsPerSecond(double value) => value >= 100
    ? '${value.toStringAsFixed(0)} ops/s'
    : '${value.toStringAsFixed(1)} ops/s';

/// A cell's rate (MB/s when [size] is given) and time per operation.
String cellText(double value, int? size) =>
    '${size == null ? operationsPerSecond(value) : megabytesPerSecond(value, size)}, ${timePerOperation(value)}';

/// The mean time one operation took, from its rate.
String timePerOperation(double ops) {
  final micros = 1e6 / ops;
  if (micros < 1000) {
    return '${micros.toStringAsFixed(micros < 10 ? 2 : 1)} us';
  }
  if (micros < 1e6) {
    return '${(micros / 1000).toStringAsFixed(micros < 1e4 ? 2 : 1)} ms';
  }
  return '${(micros / 1e6).toStringAsFixed(2)} s';
}

/// The change of [value] against [previous] as a signed percentage.
String changeSince(double previous, double value) {
  final pct = (value / previous - 1) * 100;
  final sign = pct >= 0 ? '+' : '';
  return '$sign${pct.toStringAsFixed(0)}%';
}

/// The change column: [value] against [before], or `new` without both.
String changeCell(double? before, double? value) =>
    before == null || value == null ? 'new' : changeSince(before, value);

/// How much longer or shorter one operation takes at [value] than at the
/// [reference] rate, signed from the reference's point of view.
String timeDifference(double reference, double value) {
  final micros = 1e6 / value - 1e6 / reference;
  final sign = micros >= 0 ? '+' : '-';
  return '$sign${timePerOperation(1e6 / micros.abs())}';
}

/// How [value] relates to the [reference] rate: factor and time difference.
String compareRates(double reference, double value) {
  final factor = value < reference
      ? '${(reference / value).toStringAsFixed(1)}x slower'
      : '${(value / reference).toStringAsFixed(1)}x faster';
  return '$factor, ${timeDifference(reference, value)}';
}
