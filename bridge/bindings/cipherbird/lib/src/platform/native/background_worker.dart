part of 'native_platform.dart';

/// One background isolate kept for the life of the process.
///
/// `Isolate.run` starts a fresh isolate for every job, which costs tens of
/// microseconds and binds the engine again inside it. This worker pays that
/// once. It takes one job at a time: [tryRun] returns null while a job is in
/// flight, and the caller then falls back to `Isolate.run`, so concurrent jobs
/// still run in parallel. An idle worker holds no port open in the calling
/// isolate, so it never keeps a program from exiting.
final class _BackgroundWorker {
  _BackgroundWorker._();

  /// The process-wide worker.
  static final _BackgroundWorker shared = _BackgroundWorker._();

  static const String _died = 'cipherbird worker exited';

  Future<(Isolate, SendPort)>? _worker;
  bool _busy = false;

  /// Runs [task] on the worker, or returns null when the worker is busy.
  Future<R>? tryRun<R>(FutureOr<R> Function() task) {
    if (_busy) {
      return null;
    }
    _busy = true;
    return _send(task).whenComplete(() => _busy = false);
  }

  Future<R> _send<R>(FutureOr<R> Function() task) async {
    final (isolate, inbox) = await _start();
    final reply = Completer<Object?>();
    final port = RawReceivePort(reply.complete);
    isolate.addOnExitListener(port.sendPort, response: _died);
    inbox.send((task, port.sendPort));
    final outcome = await reply.future;
    port.close();
    isolate.removeOnExitListener(port.sendPort);
    if (outcome == _died) {
      _worker = null;
      throw RemoteError('the CipherBird worker isolate exited', '');
    }
    final (ok, value, stack) = outcome! as (bool, Object?, String);
    if (ok) {
      return value as R;
    }
    Error.throwWithStackTrace(value!, StackTrace.fromString(stack));
  }

  Future<(Isolate, SendPort)> _start() async {
    try {
      return await (_worker ??= _spawn());
    } on Object {
      _worker = null;
      rethrow;
    }
  }

  static Future<(Isolate, SendPort)> _spawn() async {
    final ready = ReceivePort();
    final isolate = await Isolate.spawn(
      _serve,
      ready.sendPort,
      debugName: 'cipherbird-worker',
    );
    final inbox = await ready.first as SendPort;
    return (isolate, inbox);
  }

  static Future<void> _serve(SendPort ready) async {
    final inbox = ReceivePort();
    ready.send(inbox.sendPort);
    await for (final message in inbox) {
      final (task, reply) = message as (FutureOr<Object?> Function(), SendPort);
      await _answer(task, reply);
    }
  }

  static Future<void> _answer(
    FutureOr<Object?> Function() task,
    SendPort reply,
  ) async {
    try {
      reply.send((true, await task(), ''));
    } on Object catch (error, stack) {
      try {
        reply.send((false, error, '$stack'));
      } on Object {
        reply.send((false, RemoteError('$error', '$stack'), '$stack'));
      }
    }
  }
}
