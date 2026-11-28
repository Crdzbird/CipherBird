part of '../web_platform.dart';

final Map<String, Function> _registry50 = {
  'cipherbird_hpke_kem_available': (int kem) => WebEngine.current.callInt(
    '_cbw_cipherbird_hpke_kem_available',
    [kem.toJS],
  ),
  'cipherbird_hpke_keygen_kem': (int kem) => WebEngine.current.callStruct(
    '_cbw_cipherbird_hpke_keygen_kem',
    [kem.toJS],
    CipherBirdKeyPair.size,
    CipherBirdKeyPair._new,
  ),
  'cipherbird_hpke_derive_keypair_kem':
      (int kem, Pointer<NativeType> ikm, int ikmLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_hpke_derive_keypair_kem',
            [kem.toJS, ikm.address.toJS, ikmLen.toJS],
            CipherBirdKeyPair.size,
            CipherBirdKeyPair._new,
          ),
  'cipherbird_hpke_setup_s_kem':
      (
        int kem,
        int kdf,
        int aead,
        int mode,
        Pointer<NativeType> pkR,
        int pkRLen,
        Pointer<NativeType> info,
        int infoLen,
        Pointer<NativeType> psk,
        int pskLen,
        Pointer<NativeType> pskId,
        int pskIdLen,
        Pointer<NativeType> skS,
        int skSLen,
        Pointer<NativeType> outEnc,
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_hpke_setup_s_kem', [
          kem.toJS,
          kdf.toJS,
          aead.toJS,
          mode.toJS,
          pkR.address.toJS,
          pkRLen.toJS,
          info.address.toJS,
          infoLen.toJS,
          psk.address.toJS,
          pskLen.toJS,
          pskId.address.toJS,
          pskIdLen.toJS,
          skS.address.toJS,
          skSLen.toJS,
          outEnc.address.toJS,
          outError.address.toJS,
        ]),
      ),
};
