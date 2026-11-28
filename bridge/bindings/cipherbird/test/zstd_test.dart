import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List _hex(String s) => Uint8List.fromList(
  List.generate(
    s.length ~/ 2,
    (i) => int.parse(s.substring(2 * i, 2 * i + 2), radix: 16),
  ),
);

Matcher _refused(ZstdRefusal r) =>
    throwsA(isA<ZstdException>().having((e) => e.refusal, 'refusal', r));

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;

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

  test('an empty frame decodes to no bytes; a huge maximum is fine', () {
    final empty = _hex('28b52ffd2000010000');
    expect(lib.zstdDecompress(empty, maxOutput: 0, oneFrame: true), isEmpty);
    final unsized = _hex('28b52ffd045859000068656c6c6f2c207a7374647896213c');
    final text = lib.zstdDecompress(unsized, maxOutput: 0x10000000000);
    expect(utf8.decode(text), 'hello, zstd');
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
