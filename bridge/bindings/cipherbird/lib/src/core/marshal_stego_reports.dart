part of '../cipher_bird.dart';

extension _MarshalStegoReports on CipherBird {
  /// The Dart view of the engine inspection at [p], whose strings are
  /// released with `cipherbird_file_inspection_free`.
  StegoFileInspection _inspectionOf(Pointer<CipherBirdFileInspection> p) {
    final r = p.ref;
    final inspection = StegoFileInspection(
      parses: r.parses == 1,
      format: MediaFormat.fromValue(r.format),
      extensionMatches: r.extMatches == 1,
      width: r.width,
      height: r.height,
      fileSize: r.fileSize,
      detail: _readString(r.detail),
    );
    _freeStruct('cipherbird_file_inspection_free', p);
    return inspection;
  }

  /// The Dart view of the engine hidden-data report at [p], whose strings
  /// are released with `cipherbird_hidden_data_report_free`.
  StegoHiddenDataReport _hiddenReportOf(Pointer<CipherBirdHiddenDataReport> p) {
    final r = p.ref;
    final report = StegoHiddenDataReport(
      cipherbirdPayload: r.cipherbirdPayload == 1,
      lsbChiSquare: r.lsbChiSquare,
      lsbEmbeddingLikelihood: r.lsbEmbeddingLikelihood,
      samplesAnalysed: r.samplesAnalysed,
      note: _readString(r.note),
    );
    _freeStruct('cipherbird_hidden_data_report_free', p);
    return report;
  }
}
