part of '../web_platform.dart';

final Map<String, Function> _registry05 = {
  'cipherbird_cb1_local_decrypt':
      (
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
        Pointer<NativeType> token,
        int tokenLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> expectedFooter,
        int expectedFooterLen,
        Pointer<NativeType> implicit,
        int implicitLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_cb1_local_decrypt', [
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
        token.address.toJS,
        tokenLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        expectedFooter.address.toJS,
        expectedFooterLen.toJS,
        implicit.address.toJS,
        implicitLen.toJS,
      ]),
  'cipherbird_cb1_public_sign_len': (int msgLen, int footerLen) =>
      WebEngine.current.callInt('_cbw_cipherbird_cb1_public_sign_len', [
        msgLen.toJS,
        footerLen.toJS,
      ]),
  'cipherbird_cb1_public_verify_cap': (int tokenLen) => WebEngine.current
      .callInt('_cbw_cipherbird_cb1_public_verify_cap', [tokenLen.toJS]),
  'cipherbird_cb1_public_sign':
      (
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> footer,
        int footerLen,
        Pointer<NativeType> implicit,
        int implicitLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_cb1_public_sign', [
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        msg.address.toJS,
        msgLen.toJS,
        footer.address.toJS,
        footerLen.toJS,
        implicit.address.toJS,
        implicitLen.toJS,
      ]),
  'cipherbird_cb1_public_verify':
      (
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
        Pointer<NativeType> token,
        int tokenLen,
        Pointer<NativeType> publicKey,
        int pkLen,
        Pointer<NativeType> expectedFooter,
        int expectedFooterLen,
        Pointer<NativeType> implicit,
        int implicitLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_cb1_public_verify', [
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
        token.address.toJS,
        tokenLen.toJS,
        publicKey.address.toJS,
        pkLen.toJS,
        expectedFooter.address.toJS,
        expectedFooterLen.toJS,
        implicit.address.toJS,
        implicitLen.toJS,
      ]),
  'cipherbird_token_formats': (Pointer<NativeType> out, int outCap) =>
      WebEngine.current.callInt('_cbw_cipherbird_token_formats', [
        out.address.toJS,
        outCap.toJS,
      ]),
};
