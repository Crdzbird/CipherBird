import 'dart:io';
import 'dart:isolate';

/// The version of each measured package as this run loaded it, read from
/// the pubspec beside the resolved package, by record library name.
Future<Map<String, String>> loadedVersions() async => {
  'cipherbird': await _version('cipherbird_dart'),
  'pointycastle': await _version('pointycastle'),
  'cryptography': await _version('cryptography'),
  'crypto': await _version('crypto'),
};

Future<String> _version(String package) async {
  final lib = await Isolate.resolvePackageUri(Uri.parse('package:$package/'));
  if (lib == null) {
    return 'unknown';
  }
  final lines = File.fromUri(lib.resolve('../pubspec.yaml')).readAsLinesSync();
  final line = lines.firstWhere(
    (l) => l.startsWith('version:'),
    orElse: () => 'version: unknown',
  );
  return line.substring('version:'.length).trim();
}
