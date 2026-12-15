part of '../../../cipher_bird.dart';

/// FROST threshold-signature methods on CipherBird.
extension CipherBirdFrostCommitWithNonces on CipherBird {
  /// Deterministic round-1 commit from caller-supplied nonces (test vectors).
  (FrostNonces, FrostCommitment) frostCommitWithNonces(
    int identifier,
    Uint8List hiding,
    Uint8List binding,
  ) => _withNativeAll(
    [hiding, binding],
    (p) => _frostCommitOut(
      (out) => _bind(
        'cipherbird_frost_commit_with_nonces',
        (l, s) =>
            l.lookupFunction<
              _FrostCommitWithNoncesNative,
              _FrostCommitWithNoncesCall
            >(s),
      )(identifier, p[0], hiding.length, p[1], binding.length, out),
      identifier,
    ),
  );

  (FrostNonces, FrostCommitment) _frostCommitOut(
    int Function(Pointer<CipherBirdFrostCommit> out) call,
    int identifier,
  ) => _frostOwnedOut(
    'cipherbird_frost_commit_free',
    calloc<CipherBirdFrostCommit>(),
    call,
    (o) => (
      FrostNonces(
        _frostCopy(o.ref.hidingNonce),
        _frostCopy(o.ref.bindingNonce),
      ),
      FrostCommitment(
        identifier,
        _frostCopy(o.ref.hidingCommit),
        _frostCopy(o.ref.bindingCommit),
      ),
    ),
  );

  (Pointer<Uint16>, Pointer<Uint8>, Pointer<Uint8>) _frostBufs(
    List<FrostCommitment> cs,
  ) {
    final n = cs.length;
    final ids = calloc<Uint16>(n == 0 ? 1 : n);
    final hid = calloc<Uint8>(n == 0 ? 1 : n * 32);
    final bnd = calloc<Uint8>(n == 0 ? 1 : n * 32);
    if (n > 0) {
      final hidList = hid.asTypedList(n * 32);
      final bndList = bnd.asTypedList(n * 32);
      for (var i = 0; i < n; i++) {
        ids[i] = cs[i].identifier;
        hidList.setAll(i * 32, cs[i].hiding);
        bndList.setAll(i * 32, cs[i].binding);
      }
    }
    return (ids, hid, bnd);
  }
}
