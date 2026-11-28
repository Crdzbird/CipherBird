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
        Uint8List? out;
        try {
          out = lib.zstdDecompress(
            _hex(v['frame']! as String),
            maxOutput: v['max_output']! as int,
            oneFrame: flags & 1 != 0,
            requireContentSize: flags & 2 != 0,
          );
        } on ZstdException catch (e) {
          result = names[e.refusal.code]!;
        }
        expect(result, v['result'], reason: name);
        if (out != null) {
          expect(out.length, v['output_len'], reason: name);
          expect(_toHex(lib.sha256(out)), v['output_sha256'], reason: name);
        }
      }
    },
  );
}
