part of '../web_platform.dart';

final Map<String, Function> _registry50 = {
  'cipherbird_keyring_add_device_slot':
      (Pointer<NativeType> kr, Pointer<NativeType> factorKey, int len) =>
          WebEngine.current.callInt('_cbw_cipherbird_keyring_add_device_slot', [
            kr.address.toJS,
            factorKey.address.toJS,
            len.toJS,
          ]),
  'cipherbird_keyring_add_passphrase_slot':
      (Pointer<NativeType> kr, Pointer<NativeType> passphrase, int kdfPreset) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_keyring_add_passphrase_slot',
            [kr.address.toJS, passphrase.address.toJS, kdfPreset.toJS],
          ),
  'cipherbird_keyring_slot_count': (Pointer<NativeType> kr) => WebEngine.current
      .callInt('_cbw_cipherbird_keyring_slot_count', [kr.address.toJS]),
  'cipherbird_keyring_remove_slot': (Pointer<NativeType> kr, int index) =>
      WebEngine.current.callInt('_cbw_cipherbird_keyring_remove_slot', [
        kr.address.toJS,
        index.toJS,
      ]),
  'cipherbird_keyring_serialise': (Pointer<NativeType> kr) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_keyring_serialise',
        [kr.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_keyring_deserialise':
      (Pointer<NativeType> blob, int len, Pointer<NativeType> outError) =>
          Pointer<Void>._(
            WebEngine.current.callInt('_cbw_cipherbird_keyring_deserialise', [
              blob.address.toJS,
              len.toJS,
              outError.address.toJS,
            ]),
          ),
  'cipherbird_keyring_unlock_with_device':
      (Pointer<NativeType> kr, Pointer<NativeType> factorKey, int len) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_keyring_unlock_with_device',
            [kr.address.toJS, factorKey.address.toJS, len.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_keyring_add_hardware_slot':
      (Pointer<NativeType> kr, Pointer<NativeType> keyId, int keyIdLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_keyring_add_hardware_slot',
            [kr.address.toJS, keyId.address.toJS, keyIdLen.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_keyring_set_hardware_blob':
      (
        Pointer<NativeType> kr,
        int index,
        Pointer<NativeType> blob,
        int blobLen,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_keyring_set_hardware_blob',
        [kr.address.toJS, index.toJS, blob.address.toJS, blobLen.toJS],
      ),
  'cipherbird_keyring_slot_type': (Pointer<NativeType> kr, int index) =>
      WebEngine.current.callInt('_cbw_cipherbird_keyring_slot_type', [
        kr.address.toJS,
        index.toJS,
      ]),
  'cipherbird_keyring_hardware_slot':
      (
        Pointer<NativeType> kr,
        int index,
        Pointer<NativeType> outKeyId,
        Pointer<NativeType> outBlob,
      ) => WebEngine.current.callInt('_cbw_cipherbird_keyring_hardware_slot', [
        kr.address.toJS,
        index.toJS,
        outKeyId.address.toJS,
        outBlob.address.toJS,
      ]),
};
