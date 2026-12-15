part of '../web_platform.dart';

final Map<String, Function> _registry07 = {
  'cipherbird_token_peek_footer':
      (
        Pointer<NativeType> token,
        int tokenLen,
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_token_peek_footer', [
        token.address.toJS,
        tokenLen.toJS,
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
      ]),
  'cipherbird_committing_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_committing_encrypt', [
        plaintext.address.toJS,
        ptLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_committing_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_committing_decrypt', [
        ciphertext.address.toJS,
        ctLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_molecular_seal':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> passphrase,
        Pointer<NativeType> aad,
        int aadLen,
        int ops,
        int mem,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_molecular_seal', [
        plaintext.address.toJS,
        ptLen.toJS,
        passphrase.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        (ops % 4294967296).toJS,
        (ops ~/ 4294967296).toJS,
        mem.toJS,
        out.address.toJS,
      ]),
  'cipherbird_molecular_open':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> passphrase,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_molecular_open', [
        envelope.address.toJS,
        envLen.toJS,
        passphrase.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
};
