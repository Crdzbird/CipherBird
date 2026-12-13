@TestOn('vm')
library;

import 'dart:isolate';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

/// The native runner's long-lived worker: reused, faithful about errors,
/// parallel when busy, and replaced when it dies.
void main() {
  const runner = CipherBirdIsolateRunner();

  test('runs jobs off the calling isolate, again and again', () async {
    final caller = Isolate.current.debugName;
    for (var i = 0; i < 20; i++) {
      final where = await runner.runHeavy(() => Isolate.current.debugName);
      expect(where, isNot(caller));
      expect(await runner.runHeavy(() => i * 3), i * 3);
    }
  });

  test('sequential jobs reuse one worker isolate', () async {
    final names = <String?>{};
    for (var i = 0; i < 10; i++) {
      names.add(await runner.runHeavy(() => Isolate.current.debugName));
    }
    expect(names, {'cipherbird-worker'});
  });

  test('an error arrives with its own type', () async {
    await expectLater(
      runner.runHeavy<int>(() => throw ArgumentError('bad input')),
      throwsA(isA<ArgumentError>()),
    );
    expect(await runner.runHeavy(() => 'still serving'), 'still serving');
  });

  test('an async job is awaited on the worker', () async {
    final value = await runner.runHeavy(() async {
      await Future<void>.delayed(const Duration(milliseconds: 5));
      return 'later';
    });
    expect(value, 'later');
  });

  test('concurrent jobs all finish, beside the worker', () async {
    final results = await Future.wait([
      for (var i = 0; i < 8; i++) runner.runHeavy(() => i * i),
    ]);
    expect(results, [for (var i = 0; i < 8; i++) i * i]);
  });

  test('a result that cannot be sent fails instead of hanging', () async {
    await expectLater(runner.runHeavy(RawReceivePort.new), throwsA(anything));
    expect(await runner.runHeavy(() => 1), 1);
  });

  test('a worker that exits mid-job is reported and replaced', () async {
    await expectLater(
      runner.runHeavy<int>(Isolate.exit),
      throwsA(isA<RemoteError>()),
    );
    expect(await runner.runHeavy(() => 'replaced'), 'replaced');
  });

  test('engine calls work on the worker', () async {
    final hex = await runner.runHeavy(
      () => CipherBird.instance.easy.sha256Hex('abc'),
    );
    expect(hex, startsWith('ba7816bf'));
  });
}
