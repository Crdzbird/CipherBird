import 'dart:io';
import 'package:material_ui/material_ui.dart';
import 'app.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();

  // On mobile the native code is bundled in the app (iOS: embedded
  // xcframework, Android: jniLibs), so there is no host path — load the
  // platform default. On desktop, resolve a dev path: env var > build output.
  final isMobile = Platform.isIOS || Platform.isAndroid;
  final String? libPath = isMobile
      ? null
      : (Platform.environment['CIPHERBIRD_PATH'] ??
          '${Directory.current.parent.parent.path}/build/release/libcipherbird_c.dylib');

  runApp(CipherBirdApp(initialLibPath: libPath));
}
