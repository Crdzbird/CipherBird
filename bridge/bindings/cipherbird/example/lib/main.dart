import 'package:cipherbird/cipherbird.dart';
import 'package:cipherbird_example/showcase_app.dart';
import 'package:material_ui/material_ui.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await CipherBird.preload();
  runApp(const ShowcaseApp());
}
