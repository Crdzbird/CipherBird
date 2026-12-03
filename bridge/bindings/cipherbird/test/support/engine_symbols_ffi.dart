import 'dart:ffi';

/// The names in [names] that the library at [path] does not export.
List<String> missingSymbols(String path, List<String> names) {
  final engine = DynamicLibrary.open(path);
  return names.where((n) => !engine.providesSymbol(n)).toList();
}
