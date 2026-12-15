/// One measurement: the iterations in each timed batch and the median
/// nanoseconds per iteration over the batches.
final class Sample {
  /// A measurement of [iters] iterations per batch at [nsPerOp].
  const factory Sample({required int iters, required double nsPerOp}) =
      Sample._;

  const Sample._({required this.iters, required this.nsPerOp});

  /// Iterations in each timed batch.
  final int iters;

  /// Median nanoseconds per iteration.
  final double nsPerOp;

  /// Iterations per second at the median.
  double get opsPerSecond => 1e9 / nsPerOp;
}
