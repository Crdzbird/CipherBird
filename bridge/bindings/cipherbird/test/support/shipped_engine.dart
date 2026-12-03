import 'dart:io';

/// The release asset name of the engine for a Linux or Windows host, as
/// pinned in desktop_engines.sha256; null on other hosts. The architecture
/// comes from Platform.version (`on "linux_arm64"`), not dart:ffi, so the
/// suite still compiles for the web.
String? desktopAsset() {
  if (Platform.isLinux) {
    final arm = Platform.version.contains('"linux_arm64"');
    return 'libcipherbird-linux-${arm ? 'arm64' : 'x64'}.so';
  }
  return Platform.isWindows ? 'cipherbird-windows-x64.dll' : null;
}

/// The engine a test opens, named by CIPHERBIRD_LIBRARY: on Linux and
/// Windows CI points it at the engine it built for that runner.
String? testedEngine() => Platform.environment['CIPHERBIRD_LIBRARY'];

/// The SHA-256 desktop_engines.sha256 pins for [asset], or null.
String? pinnedSha256(String asset) {
  for (final line in File('desktop_engines.sha256').readAsLinesSync()) {
    final m = RegExp(r'^([0-9a-f]{64})\s+\*?(\S+)$').firstMatch(line);
    if (m != null && m.group(2) == asset) {
      return m.group(1);
    }
  }
  return null;
}
