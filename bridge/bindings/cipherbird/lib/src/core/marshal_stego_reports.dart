part of '../cipher_bird.dart';

extension _MarshalStegoReports on CipherBird {
  /// Converts an engine inspection, freeing its strings; throws on error.
  StegoFileInspection _inspectionOf(CipherBirdFileInspection r) {
    final detail = _takeString(r.detail);
    _throwIfError(r.error);
    return StegoFileInspection(
      parses: r.parses == 1,
      format: MediaFormat.fromValue(r.format),
      extensionMatches: r.extMatches == 1,
      width: r.width,
      height: r.height,
      fileSize: r.fileSize,
      detail: detail,
    );
  }

  /// Converts an engine hidden-data report, freeing its strings; throws on
  /// error.
  StegoHiddenDataReport _hiddenReportOf(CipherBirdHiddenDataReport r) {
    final note = _takeString(r.note);
    _throwIfError(r.error);
    return StegoHiddenDataReport(
      cipherbirdPayload: r.cipherbirdPayload == 1,
      lsbChiSquare: r.lsbChiSquare,
      lsbEmbeddingLikelihood: r.lsbEmbeddingLikelihood,
      samplesAnalysed: r.samplesAnalysed,
      note: note,
    );
  }

  String _takeString(Pointer<Utf8> s) {
    if (s == nullptr) {
      return '';
    }
    final value = s.toDartString();
    _core.strFree(s);
    return value;
  }

  void _throwIfError(Pointer<Utf8> error) {
    if (error != nullptr) {
      throw Exception(_takeString(error));
    }
  }
}
