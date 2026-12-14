import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:cipherbird_dart/install/desktop_engine.dart';
import 'package:cipherbird_dart/install/engine_installer.dart';
import 'package:cipherbird_dart/install/engine_pins.dart';

/// Installs this machine's CipherBird engine on Linux or Windows, which the
/// package does not carry: `dart run cipherbird_dart:install_engine [dir]`.
/// The engine is the one the release of this package version publishes,
/// checked against the SHA-256 the package pins, and is written to
/// `<dir>/native/<os>-<arch>/` (default: the current directory), where the
/// loader finds it.
Future<void> main(List<String> args) async {
  final engine = DesktopEngine.forAbi(Abi.current());
  if (engine == null) {
    stdout.writeln(
      'cipherbird: ${Abi.current()} needs no download; '
      'the package carries its engine or the release has none for it',
    );
    return;
  }
  final root = await _packageRoot();
  final installer = EngineInstaller(
    version: _version(File('${root.path}/pubspec.yaml').readAsStringSync()),
    pins: EnginePins.parse(
      File('${root.path}/desktop_engines.sha256').readAsStringSync(),
    ),
    fetch: _download,
  );
  final target = Directory(args.isEmpty ? Directory.current.path : args.first);
  stdout.writeln('cipherbird: downloading ${installer.urlOf(engine)}');
  final file = await installer.install(engine, target);
  stdout.writeln('cipherbird: installed ${file.path}');
}

Future<Directory> _packageRoot() async {
  final library = await Isolate.resolvePackageUri(
    Uri.parse('package:cipherbird_dart/cipherbird_dart.dart'),
  );
  if (library == null) {
    throw StateError('cipherbird: cipherbird_dart is not a dependency');
  }
  return File.fromUri(library).parent.parent;
}

String _version(String pubspec) {
  final match = RegExp(
    r'^version:\s*(\S+)',
    multiLine: true,
  ).firstMatch(pubspec);
  if (match == null) throw StateError('cipherbird: no version in pubspec');
  return match.group(1)!;
}

Future<List<int>> _download(Uri uri) async {
  final client = HttpClient();
  try {
    final response = await (await client.getUrl(uri)).close();
    if (response.statusCode != HttpStatus.ok) {
      await response.drain<void>();
      throw HttpException('cipherbird: HTTP ${response.statusCode}', uri: uri);
    }
    final bytes = BytesBuilder(copy: false);
    await response.forEach(bytes.add);
    return bytes.takeBytes();
  } finally {
    client.close();
  }
}
