/// The desktop engines a release publishes outside the package, and where
/// the loader looks for each one.
library;

import 'dart:ffi';

/// A desktop engine a CipherBird release publishes but the package does not
/// carry: where the loader looks for it and the release asset it comes from.
final class DesktopEngine {
  /// The engine in loader slot [slot] (such as `linux-x64`), published as
  /// release asset [asset] and opened as [fileName].
  const factory DesktopEngine({
    required String slot,
    required String asset,
    required String fileName,
  }) = DesktopEngine._;

  const DesktopEngine._({
    required this.slot,
    required this.asset,
    required this.fileName,
  });

  /// The folder under `native/` the loader searches, `<os>-<arch>`.
  final String slot;

  /// The name of the release asset.
  final String asset;

  /// The file name the loader opens.
  final String fileName;

  /// Every engine the release publishes for download.
  static const List<DesktopEngine> all = [
    DesktopEngine._(
      slot: 'linux-x64',
      asset: 'libcipherbird-linux-x64.so',
      fileName: 'libcipherbird.so',
    ),
    DesktopEngine._(
      slot: 'linux-arm64',
      asset: 'libcipherbird-linux-arm64.so',
      fileName: 'libcipherbird.so',
    ),
    DesktopEngine._(
      slot: 'windows-x64',
      asset: 'cipherbird-windows-x64.dll',
      fileName: 'cipherbird.dll',
    ),
    DesktopEngine._(
      slot: 'darwin-x64',
      asset: 'libcipherbird-darwin-x64.dylib',
      fileName: 'libcipherbird.dylib',
    ),
  ];

  /// The engine for [abi], or null when the release publishes none for it
  /// (the package carries the Apple silicon macOS engine).
  static DesktopEngine? forAbi(Abi abi) {
    final slot = switch (abi) {
      Abi.linuxX64 => 'linux-x64',
      Abi.linuxArm64 => 'linux-arm64',
      Abi.windowsX64 => 'windows-x64',
      Abi.macosX64 => 'darwin-x64',
      _ => null,
    };
    for (final engine in all) {
      if (engine.slot == slot) return engine;
    }
    return null;
  }
}
