part of '../cipher_bird.dart';

/// Where an engine status becomes a value or a [CipherBirdException]. The
/// engine's message is thread-local, so it is read right after the failing
/// call, before any other engine call on this thread.
extension _MarshalStatus on CipherBird {
  /// Returns for `CIPHERBIRD_OK`; throws the failure of [status] otherwise.
  void _check(int status) {
    if (status != CipherBirdStatus.ok) {
      throw _failure(status);
    }
  }

  /// The [CipherBirdException] for a nonzero [status], with the message the
  /// engine left for this thread.
  CipherBirdException _failure(int status) {
    final message = _core.lastError().toDartString();
    final name = _core.statusName(status).toDartString();
    return CipherBirdException(status, name, message);
  }

  /// The verdict of a check that returned false for every failure before
  /// ABI v4: true for OK, false for a check that did not hold or for an
  /// argument or format the check cannot read; throws for anything else
  /// (unavailable, out of memory, internal).
  bool _verified(int status) => switch (status) {
    CipherBirdStatus.ok => true,
    CipherBirdStatus.verify ||
    CipherBirdStatus.argument ||
    CipherBirdStatus.format => false,
    _ => throw _failure(status),
  };

  /// Runs [call] on the zeroed out-parameter [out] (allocate it with
  /// `calloc` at the call site), checks the status and returns [read] of
  /// the filled value. [out] itself is freed afterwards; whatever [read]
  /// takes ownership of (buffers, strings) it must release.
  R _out<T extends NativeType, R>(
    Pointer<T> out,
    int Function(Pointer<T> out) call,
    R Function(Pointer<T> out) read,
  ) {
    try {
      _check(call(out));
      return read(out);
    } finally {
      calloc.free(out);
    }
  }
}

/// A [CipherBirdException] for a failure the binding detects itself, before
/// or after the engine call, with the status that fits it.
CipherBirdException _error(int status, String message) =>
    CipherBirdException(status, CipherBirdStatus.nameOf(status), message);
