part of '../web_platform.dart';

final Map<String, Function> _registry52 = {
  'cipherbird_keyring_unlock_with_hardware':
      (
        Pointer<NativeType> kr,
        int index,
        Pointer<NativeType> factor,
        int factorLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_keyring_unlock_with_hardware', [
            kr.address.toJS,
            index.toJS,
            factor.address.toJS,
            factorLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_keyring_unlock_with_passphrase':
      (
        Pointer<NativeType> kr,
        Pointer<NativeType> passphrase,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_keyring_unlock_with_passphrase',
        [kr.address.toJS, passphrase.address.toJS, out.address.toJS],
      ),
  'cipherbird_keyring_free': (Pointer<NativeType> kr) => WebEngine.current
      .callVoid('_cbw_cipherbird_keyring_free', [kr.address.toJS]),
  'cipherbird_xwing_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_xwing_keygen', [out.address.toJS]),
  'cipherbird_xwing_keypair_from_seed':
      (Pointer<NativeType> seed, int seedLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_xwing_keypair_from_seed', [
            seed.address.toJS,
            seedLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_xwing_encapsulate':
      (Pointer<NativeType> publicKey, int pkLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_xwing_encapsulate', [
            publicKey.address.toJS,
            pkLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_xwing_decapsulate':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_xwing_decapsulate', [
        ciphertext.address.toJS,
        ctLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hpke_kem_available': (int kem) => WebEngine.current.callInt(
    '_cbw_cipherbird_hpke_kem_available',
    [kem.toJS],
  ),
  'cipherbird_hpke_keygen_kem': (int kem, Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_hpke_keygen_kem', [kem.toJS, out.address.toJS]),
  'cipherbird_hpke_derive_keypair_kem':
      (int kem, Pointer<NativeType> ikm, int ikmLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_hpke_derive_keypair_kem', [
            kem.toJS,
            ikm.address.toJS,
            ikmLen.toJS,
            out.address.toJS,
          ]),
};
