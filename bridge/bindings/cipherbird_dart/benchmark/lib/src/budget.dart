/// How long one measurement warms up and how long it then times batches,
/// following bench/README.md: at least [warmup] of untimed calls, then
/// batches until [measure] has passed and at least five batches ran.
final class Budget {
  /// A budget with the given warm-up and timed durations.
  const factory Budget({required Duration warmup, required Duration measure}) =
      Budget._;

  const Budget._({required this.warmup, required this.measure});

  /// The full run of bench/README.md: 0.2 s warm-up, 1 s of batches.
  static const full = Budget._(
    warmup: Duration(milliseconds: 200),
    measure: Duration(seconds: 1),
  );

  /// The quick run of `run.sh --quick`: about 0.1 s per operation.
  static const quick = Budget._(
    warmup: Duration(milliseconds: 20),
    measure: Duration(milliseconds: 100),
  );

  /// Untimed calls before the first batch.
  final Duration warmup;

  /// The least time the timed batches take together.
  final Duration measure;
}
