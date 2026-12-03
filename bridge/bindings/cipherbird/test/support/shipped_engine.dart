import 'dart:ffi';
import 'dart:io';

/// The engine this plugin ships for a Linux or Windows host, the file the
/// Flutter tool bundles into apps, relative to the plugin root; null on other
/// hosts.
String? shippedEngine() {
  final arm = Abi.current() == Abi.linuxArm64;
  if (Platform.isLinux) {
    return 'linux/${arm ? 'arm64' : 'x64'}/libcipherbird.so';
  }
  return Platform.isWindows ? 'windows/x64/cipherbird.dll' : null;
}

/// The engine a test opens: the shipped one on Linux and Windows, so the test
/// runs exactly that file, else the one named by CIPHERBIRD_LIBRARY.
String? testedEngine() =>
    shippedEngine() ?? Platform.environment['CIPHERBIRD_LIBRARY'];
