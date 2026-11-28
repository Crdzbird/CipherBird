import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List _hex(String s) => Uint8List.fromList(
  List.generate(
    s.length ~/ 2,
    (i) => int.parse(s.substring(2 * i, 2 * i + 2), radix: 16),
  ),
);

String _toHex(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Matcher _refused(ZstdRefusal r) =>
    throwsA(isA<ZstdException>().having((e) => e.refusal, 'refusal', r));

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;
  const isWeb = bool.fromEnvironment('dart.library.js_interop');

  test(
    'every vector of tests/vectors/zstd is decoded or refused as pinned',
    () {
      if (isWeb) {
        return;
      }
      final file = File('../../../tests/vectors/zstd/vectors.json');
      final doc = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
      final names = (doc['codes']! as Map<String, Object?>).map(
        (k, v) => MapEntry(v! as int, k),
      );
      final vectors = (doc['vectors']! as List).cast<Map<String, Object?>>();
      expect(vectors.length, greaterThanOrEqualTo(40));
      for (final v in vectors) {
        final flags = v['flags']! as int;
        final name = v['name']! as String;
        var result = 'ok';
        try {
          final out = lib.zstdDecompress(
            _hex(v['frame']! as String),
            maxOutput: v['max_output']! as int,
            oneFrame: flags & 1 != 0,
            requireContentSize: flags & 2 != 0,
          );
          expect(out.length, v['output_len'], reason: name);
          expect(_toHex(lib.sha256(out)), v['output_sha256'], reason: name);
        } on ZstdException catch (e) {
          result = names[e.refusal.code]!;
        }
        expect(result, v['result'], reason: name);
      }
    },
  );

  test('a reference frame decodes and each refusal is its own', () {
    final sized = _hex('28b52ffd240b59000068656c6c6f2c207a7374647896213c');
    final unsized = _hex('28b52ffd045859000068656c6c6f2c207a7374647896213c');
    final text = lib.zstdDecompress(sized, maxOutput: 11, oneFrame: true);
    expect(utf8.decode(text), 'hello, zstd');
    expect(
      utf8.decode(lib.zstdDecompress(unsized, maxOutput: 11)),
      'hello, zstd',
    );
    expect(
      () => lib.zstdDecompress(sized, maxOutput: 10),
      _refused(ZstdRefusal.tooLarge),
    );
    expect(
      () =>
          lib.zstdDecompress(unsized, maxOutput: 11, requireContentSize: true),
      _refused(ZstdRefusal.noContentSize),
    );
    expect(
      () => lib.zstdDecompress(
        Uint8List.fromList([...sized, ...sized]),
        maxOutput: 22,
        oneFrame: true,
      ),
      _refused(ZstdRefusal.frameCount),
    );
    expect(
      () =>
          lib.zstdDecompress(Uint8List.fromList([...sized, 0]), maxOutput: 11),
      _refused(ZstdRefusal.trailingData),
    );
    expect(
      () => lib.zstdDecompress(Uint8List(0), maxOutput: 16),
      _refused(ZstdRefusal.malformed),
    );
  });

  test('refusal codes are the engine codes; a negative maximum throws', () {
    expect(ZstdRefusal.values.map((r) => r.code), [-2, -3, -4, -5, -6, -7]);
    expect(ZstdRefusal.fromCode(-8), isNull);
    expect(
      () => lib.zstdDecompress(Uint8List(0), maxOutput: -1),
      throwsA(isA<RangeError>()),
    );
  });
}
