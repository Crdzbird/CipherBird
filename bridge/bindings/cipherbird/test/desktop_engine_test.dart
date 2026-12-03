@TestOn('vm')
library;

import 'dart:ffi';
import 'dart:io';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/shipped_engine.dart';

void main() {
  final shipped = shippedEngine();
  final path = testedEngine();

  test('the plugin ships an engine for this Linux or Windows host', () {
    expect(File(shipped!).existsSync(), isTrue, reason: '$shipped missing');
  }, skip: shipped == null ? 'not a Linux or Windows host' : false);

  test('the engine exports every function of bridge/cipherbird_c.h', () {
    final engine = DynamicLibrary.open(path!);
    final names = File('../../cipherbird_c.h')
        .readAsLinesSync()
        .where((l) => l.startsWith('CRYPTO_API'))
        .map((l) => RegExp(r'(cipherbird_\w+)\s*\(').firstMatch(l)?.group(1))
        .whereType<String>()
        .where((n) => !n.endsWith('_for_testing'))
        .toList();
    expect(names.length, greaterThan(300));
    expect(names.where((n) => !engine.providesSymbol(n)), isEmpty);
  }, skip: path == null ? 'no engine path on this host' : false);

  test('desktop engines carry P-256 (desktop libcrypto trim)', () {
    final lib = CipherBird.load(path)..init();
    expect(lib.p256Available(), isTrue);
  }, skip: shipped == null ? 'not a Linux or Windows host' : false);
}
