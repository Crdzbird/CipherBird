@TestOn('vm')
library;

import 'dart:io';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/engine_symbols_web.dart'
    if (dart.library.ffi) 'support/engine_symbols_ffi.dart';
import 'support/shipped_engine.dart';

void main() {
  final asset = desktopAsset();
  final path = testedEngine();
  const notDesktop = 'not a Linux or Windows host';

  test('the package pins a SHA-256 for this host\'s release engine', () {
    expect(pinnedSha256(asset!), isNotNull, reason: '$asset is not pinned');
  }, skip: asset == null ? notDesktop : false);

  test('CIPHERBIRD_LIBRARY names the engine under test', () {
    expect(path, isNotNull, reason: 'set CIPHERBIRD_LIBRARY to the engine');
    expect(File(path!).existsSync(), isTrue, reason: '$path missing');
  }, skip: asset == null ? notDesktop : false);

  test('the engine exports every function of bridge/cipherbird_c.h', () {
    final names = File('../../cipherbird_c.h')
        .readAsLinesSync()
        .where((l) => l.startsWith('CRYPTO_API'))
        .map((l) => RegExp(r'(cipherbird_\w+)\s*\(').firstMatch(l)?.group(1))
        .whereType<String>()
        .where((n) => !n.endsWith('_for_testing'))
        .toList();
    expect(names.length, greaterThan(300));
    expect(missingSymbols(path!, names), isEmpty);
  }, skip: path == null ? 'no engine path on this host' : false);

  test('desktop engines carry P-256 (desktop libcrypto trim)', () {
    final lib = CipherBird.load(path)..init();
    expect(lib.p256Available(), isTrue);
  }, skip: asset == null ? notDesktop : false);
}
