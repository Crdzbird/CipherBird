import 'package:flutter_test/flutter_test.dart';

import 'package:cipherbird_example/main.dart';

void main() {
  testWidgets('the app builds its home page', (WidgetTester tester) async {
    await tester.pumpWidget(const CipherBirdApp());

    expect(find.byType(HomePage), findsOneWidget);
  });
}
