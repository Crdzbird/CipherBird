import 'package:cipherbird_benchmark/src/budget.dart';
import 'package:cipherbird_benchmark/src/measure.dart';
import 'package:cipherbird_benchmark/src/sample.dart';
import 'package:cipherbird_benchmark/src/timing.dart';

/// Collects comparison rows and renders them as Markdown. Every cell
/// carries the rate and the mean time of one operation; comparison cells
/// add the factor and the time difference against the reference, and the
/// reference cell the change against the previous release when known.
final class BenchmarkTable {
  /// Creates a table whose first column names the reference implementation.
  BenchmarkTable(
    this.columns, {
    required this.log,
    this.previous = const {},
    this.previousLabel = 'previous',
    this.budget = Budget.full,
  });

  /// Column headers after the operation name; the first is the reference.
  final List<String> columns;

  /// Receives each finished row as it completes.
  final void Function(String line) log;

  /// Reference figures (operations per second) from the previous release.
  final Map<String, double> previous;

  /// How the previous release is named in the change column.
  final String previousLabel;

  /// How long each cell is timed.
  final Budget budget;

  final List<List<String>> _rows = [];
  final List<List<Sample?>> _samples = [];

  /// The reference column's operations per second by row name.
  final Map<String, double> referenceFigures = {};

  /// Times every implementation of one operation. A null implementation
  /// renders as `n/a`; [size] switches the unit to MB/s.
  Future<void> row(
    String name,
    List<Future<void> Function()?> implementations, {
    int? size,
  }) async {
    final cells = <String>[name];
    final samples = <Sample?>[];
    double? reference;
    for (final implementation in implementations) {
      if (implementation == null) {
        cells.add('n/a');
        samples.add(null);
        continue;
      }
      try {
        final sample = await measureAsync(implementation, budget);
        final value = sample.opsPerSecond;
        samples.add(sample);
        final text = cellText(value, size);
        if (reference == null) {
          reference = value;
          referenceFigures[name] = value;
          cells.add(text);
          continue;
        }
        cells.add('$text (${compareRates(reference, value)})');
      } on Object catch (error) {
        cells.add('error: ${error.runtimeType}');
        samples.add(null);
      }
    }
    cells.insert(2, changeCell(previous[name], reference));
    _rows.add(cells);
    _samples.add(samples);
    log(cells.join(' | '));
  }

  /// The Markdown rendering of every row so far.
  String render() {
    final headers = [columns.first, 'vs $previousLabel', ...columns.skip(1)];
    final out = StringBuffer()
      ..writeln('| Operation | ${headers.join(' | ')} |')
      ..writeln('|---|${'---|' * headers.length}');
    for (final cells in _rows) {
      out.writeln('| ${cells.join(' | ')} |');
    }
    return out.toString();
  }

  /// Every cell's measurement by row, null where a cell has none.
  List<(String, List<Sample?>)> get samples => [
    for (var i = 0; i < _rows.length; i++) (_rows[i].first, _samples[i]),
  ];
}
