part of 'native_platform.dart';

/// The production [CipherBirdRunner]: a background isolate for any job whose
/// cost reaches [inlineThreshold], and always for [runHeavy]. Jobs go to one
/// long-lived worker isolate when it is free, and to a fresh `Isolate.run`
/// isolate when it is not.
final class CipherBirdIsolateRunner implements CipherBirdRunner {
  /// Creates the runner; jobs under [inlineThreshold] cost stay inline.
  const CipherBirdIsolateRunner({this.inlineThreshold = 2048});

  /// Cost below which [run] executes inline.
  final int inlineThreshold;

  @override
  Future<R> run<R>(CipherBirdJob<R> job) async {
    if (job.cost < inlineThreshold) {
      return job.execute();
    }
    return await runHeavy(job.execute);
  }

  @override
  Future<R> runHeavy<R>(FutureOr<R> Function() task) async {
    final pending = _BackgroundWorker.shared.tryRun(task);
    if (pending != null) {
      return await pending;
    }
    return await Isolate.run(task);
  }
}
