part of '../../cipher_bird.dart';

/// FIPS profile control on CipherBird. Everything in the fips* family runs
/// inside the OpenSSL FIPS Provider (CMVP #5586) when the native library was
/// built with CIPHERBIRD_PROFILE=fips; otherwise [fipsAvailable] is false and
/// every call throws.
extension CipherBirdFips on CipherBird {
  /// Whether the loaded native library is the fips profile.
  bool get fipsAvailable =>
      _bind(
        'cipherbird_fips_available',
        (l, s) => l.lookupFunction<Int32 Function(), int Function()>(s),
      )() ==
      1;

  /// Load the validated module from [moduleDir] with the OpenSSL config at
  /// [configFile], run its self tests and enter approved mode. Null falls
  /// back to CIPHERBIRD_FIPS_MODULE_DIR and CIPHERBIRD_FIPS_CONFIG.
  void fipsInit({String? moduleDir, String? configFile}) {
    final pm = moduleDir == null ? nullptr : moduleDir.toNativeUtf8();
    final pc = configFile == null ? nullptr : configFile.toNativeUtf8();
    try {
      _check(
        _bind(
          'cipherbird_fips_init',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(Pointer<Utf8>, Pointer<Utf8>),
                int Function(Pointer<Utf8>, Pointer<Utf8>)
              >(s),
        )(pm, pc),
      );
    } finally {
      if (pm != nullptr) calloc.free(pm);
      if (pc != nullptr) calloc.free(pc);
    }
  }

  /// The provider state in this process. Outside the fips profile nothing
  /// is loaded, so every flag is false and every string empty.
  FipsStatus fipsStatus() {
    final out = calloc<CipherBirdFipsStatus>();
    try {
      final status = _bind(
        'cipherbird_fips_status',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(Pointer<CipherBirdFipsStatus>),
              int Function(Pointer<CipherBirdFipsStatus>)
            >(s),
      )(out);
      if (status == CipherBirdStatus.unavailable) {
        return _fipsStatusOf(out.ref);
      }
      _check(status);
      try {
        return _fipsStatusOf(out.ref);
      } finally {
        _freeStruct('cipherbird_fips_status_free', out);
      }
    } finally {
      calloc.free(out);
    }
  }

  FipsStatus _fipsStatusOf(CipherBirdFipsStatus s) => FipsStatus(
    loaded: s.loaded == 1,
    selfTestsPassed: s.selfTestsPassed == 1,
    approvedMode: s.approvedMode == 1,
    providerName: _readString(s.providerName),
    providerVersion: _readString(s.providerVersion),
    moduleDirectory: _readString(s.moduleDirectory),
    configFile: _readString(s.configFile),
  );
}
