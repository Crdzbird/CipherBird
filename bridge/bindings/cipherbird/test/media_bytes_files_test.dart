@TestOn('vm')
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cipherbird/cipherbird.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List noisePpm(int size, int seed) {
  final head = 'P6\n$size $size\n255\n'.codeUnits;
  final body = Uint8List(size * size * 3);
  var s = seed | 1;
  for (var i = 0; i < body.length; i++) {
    s ^= (s << 13) & 0xFFFFFFFF;
    s ^= s >> 17;
    s ^= (s << 5) & 0xFFFFFFFF;
    body[i] = s & 0xFF;
  }
  return Uint8List.fromList([...head, ...body]);
}

Future<void> main() async {
  await CipherBird.preload(runner: const CipherBirdInlineRunner());
  final lib = CipherBird.instance;
  final dir = Directory.systemTemp.createTempSync('cb_media_files');
  final keyPhoto = noisePpm(64, 0xC0FFEE);
  final keyPath = '${dir.path}/key.ppm';
  File(keyPath).writeAsBytesSync(keyPhoto);
  final secret = Uint8List.fromList('same bytes, same keys'.codeUnits);
  final aad = Uint8List.fromList('hdr'.codeUnits);
  const ppm = MediaFormat.ppmImage;

  tearDownAll(() => dir.deleteSync(recursive: true));

  test('byte entropy seals open from the file and back', () {
    final packet = lib.sealWithBytes(keyPhoto, 'meet at four', 'ctx');
    expect(
      String.fromCharCodes(lib.openFromFile(keyPath, packet, 'ctx')),
      'meet at four',
    );
    final fromFile = lib.sealFromFile(keyPath, 'meet at five', 'ctx');
    expect(
      String.fromCharCodes(lib.openWithBytes(keyPhoto, fromFile, 'ctx')),
      'meet at five',
    );
    final bytesReport = lib.assessHealthOf(keyPhoto);
    final fileReport = lib.assessFileHealth(keyPath);
    expect(bytesReport.minEntropyPerByte, fileReport.minEntropyPerByte);
    expect(bytesReport.summary, fileReport.summary);
  });

  test('the suite opens across key media bytes and files', () {
    final env = lib.suiteSealWithMedia(secret, keyPhoto, aad: aad);
    expect(lib.suiteOpenWithFile(env, keyPath, aad: aad), secret);
    final envFile = lib.suiteSealWithFile(secret, keyPath, aad: aad);
    expect(lib.suiteOpenWithMedia(envFile, keyPhoto, aad: aad), secret);
    expect(
      () => lib.suiteOpenWithMedia(env, noisePpm(64, 7), aad: aad),
      throwsException,
    );
  });

  test('a physical seal made on bytes opens from files', () {
    final coverPath = '${dir.path}/cover.ppm';
    final stegoPath = '${dir.path}/stego.ppm';
    final cover = noisePpm(128, 3);
    File(coverPath).writeAsBytesSync(cover);
    final carrier = lib.physicalSealBytes(
      keyMedia: keyPhoto,
      plaintext: secret,
      cover: cover,
      coverFormat: ppm,
      aad: aad,
    );
    File(stegoPath).writeAsBytesSync(carrier);
    expect(
      lib.physicalOpen(keyMediaPath: keyPath, stegoPath: stegoPath, aad: aad),
      secret,
    );
  });
}
