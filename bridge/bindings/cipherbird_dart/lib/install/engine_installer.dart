/// Downloads a pinned desktop engine into the package, for the platforms
/// whose engine is not bundled; `dart run cipherbird_dart:install_engine`
/// is the command-line front end.
library;

import 'dart:io';

import 'package:cipherbird_dart/install/desktop_engine.dart';
import 'package:cipherbird_dart/install/engine_pins.dart';
import 'package:crypto/crypto.dart';

/// Fetches the bytes at a URL.
typedef Fetch = Future<List<int>> Function(Uri uri);

/// Downloads a desktop engine from the CipherBird release of [version],
/// refuses it unless its SHA-256 equals the package's pin, and writes it
/// where the loader looks: `<root>/native/<slot>/<file>`.
final class EngineInstaller {
  /// An installer for release [version] checked against [pins].
  const factory EngineInstaller({
    required String version,
    required EnginePins pins,
    required Fetch fetch,
  }) = EngineInstaller._;

  const EngineInstaller._({
    required this.version,
    required this.pins,
    required this.fetch,
  });

  /// The package version, which names the release the engine comes from.
  final String version;

  /// The SHA-256 the package pins for each engine.
  final EnginePins pins;

  /// How the engine is downloaded.
  final Fetch fetch;

  /// The release URL of [engine].
  Uri urlOf(DesktopEngine engine) => Uri.https(
    'github.com',
    '/Crdzbird/CipherBird/releases/download/v$version/${engine.asset}',
  );

  /// Installs [engine] under [root] and returns the written file. Throws a
  /// [StateError] when the package pins no hash for it or the download does
  /// not match the pin; nothing is written then.
  Future<File> install(DesktopEngine engine, Directory root) async {
    final want = pins.sha256Of(engine.asset);
    if (want == null) {
      throw StateError('cipherbird: no pinned SHA-256 for ${engine.asset}');
    }
    final bytes = await fetch(urlOf(engine));
    final have = sha256.convert(bytes).toString();
    if (have != want) {
      throw StateError(
        'cipherbird: ${engine.asset} is $have, the package pins $want',
      );
    }
    final dir = Directory('${root.path}/native/${engine.slot}');
    await dir.create(recursive: true);
    final partial = File('${dir.path}/${engine.fileName}.partial');
    await partial.writeAsBytes(bytes, flush: true);
    return await partial.rename('${dir.path}/${engine.fileName}');
  }
}
