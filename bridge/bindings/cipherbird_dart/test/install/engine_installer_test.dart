@TestOn('vm')
library;

import 'dart:ffi';
import 'dart:io';

import 'package:cipherbird_dart/install/desktop_engine.dart';
import 'package:cipherbird_dart/install/engine_installer.dart';
import 'package:cipherbird_dart/install/engine_pins.dart';
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';

void main() {
  final engine = DesktopEngine.forAbi(Abi.linuxX64)!;
  final good = List<int>.generate(4096, (i) => i % 251);
  final pin = sha256.convert(good).toString();
  final pins = EnginePins.parse('$pin  ${engine.asset}\n');
  late Directory root;

  setUp(() async => root = await Directory.systemTemp.createTemp('cb'));
  tearDown(() async {
    await root.delete(recursive: true);
  });

  EngineInstaller installer(List<int> served, List<Uri> asked) =>
      EngineInstaller(
        version: '9.8.7',
        pins: pins,
        fetch: (uri) async {
          asked.add(uri);
          return served;
        },
      );

  test('writes a pinned engine where the loader looks', () async {
    final asked = <Uri>[];
    final file = await installer(good, asked).install(engine, root);
    expect(file.path, '${root.path}/native/linux-x64/libcipherbird.so');
    expect(await file.readAsBytes(), good);
    expect(asked.single.toString(), endsWith('/v9.8.7/${engine.asset}'));
  });

  test('refuses bytes that do not match the pin and writes nothing', () async {
    final tampered = [...good]..[0] ^= 1;
    await expectLater(
      installer(tampered, []).install(engine, root),
      throwsStateError,
    );
    expect(Directory('${root.path}/native').existsSync(), isFalse);
  });

  test('refuses an engine the package pins no hash for', () async {
    final windows = DesktopEngine.forAbi(Abi.windowsX64)!;
    await expectLater(
      installer(good, []).install(windows, root),
      throwsStateError,
    );
  });

  test(
    'Apple silicon needs no download; every published slot has an engine',
    () {
      expect(DesktopEngine.forAbi(Abi.macosArm64), isNull);
      expect(DesktopEngine.forAbi(Abi.macosX64)!.slot, 'darwin-x64');
      expect(DesktopEngine.all.map((e) => e.slot), [
        'linux-x64',
        'linux-arm64',
        'windows-x64',
        'darwin-x64',
      ]);
    },
  );

  test('the shipped pins cover every published engine', () {
    final shipped = EnginePins.parse(
      File('desktop_engines.sha256').readAsStringSync(),
    );
    for (final e in DesktopEngine.all) {
      expect(shipped.sha256Of(e.asset), matches(RegExp(r'^[0-9a-f]{64}$')));
    }
  });
}
