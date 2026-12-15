/// Throws a [StateError] naming [check] when [ok] is false, which aborts
/// the run before anything is timed.
void ensure(bool ok, String check) {
  if (!ok) {
    throw StateError('self-check failed: $check');
  }
}

/// Lower-case hex of [bytes].
String hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// The bytes of the hex string [text].
List<int> hexBytes(String text) => [
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
];

/// Ensures [bytes] equal the hex string [want].
void ensureHex(List<int> bytes, String want, String check) =>
    ensure(hex(bytes) == want, check);

/// Ensures [a] and [b] hold the same bytes.
void ensureSame(List<int> a, List<int> b, String check) =>
    ensure(hex(a) == hex(b), check);
